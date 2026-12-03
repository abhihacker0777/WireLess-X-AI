import asyncio
from collections import OrderedDict
import csv
import hashlib
import ipaddress
import io
import json
import logging
import math
import os
import socket
import time
from datetime import datetime, timezone
from typing import Dict, Optional, Set
from urllib.parse import urlparse
from weakref import WeakKeyDictionary

import aiosqlite
import requests
from dotenv import load_dotenv
from mac_vendor_lookup import AsyncMacLookup

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

logger = logging.getLogger("wireless_x.ledger")

_raw_db = (os.getenv("DB_PATH") or "wireless_x.db").strip() or "wireless_x.db"
DB_PATH = os.path.realpath(_raw_db if os.path.isabs(_raw_db) else os.path.join(os.path.dirname(__file__), _raw_db))
ALERT_COOLDOWN_SEC = max(1, int(os.getenv("ALERT_COOLDOWN_SEC", "60")))
WEBHOOK_URL = os.getenv("WEBHOOK_URL", "").strip()
MAX_LOG_RETENTION = int(os.getenv("MAX_LOG_RETENTION", "5000"))
MAX_DEVICE_RETENTION = int(os.getenv("MAX_DEVICE_RETENTION", "5000"))
RSSI_TX_POWER_WIFI = float(os.getenv("RSSI_TX_POWER_WIFI", "-42.0"))
RSSI_TX_POWER_BT = float(os.getenv("RSSI_TX_POWER_BT", "-40.0"))
GENESIS_HASH = "GENESIS_WIRELESS_X_AI"

mac_resolver = AsyncMacLookup()
last_alert_times: OrderedDict[str, float] = OrderedDict()
_db_locks: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = WeakKeyDictionary()
_webhook_sems: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = WeakKeyDictionary()
_bg_tasks: set[asyncio.Task] = set()


def _get_db_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _db_locks.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _db_locks[loop] = lock
    return lock


def _get_webhook_sem() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _webhook_sems.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(4)
        _webhook_sems[loop] = sem
    return sem


def is_randomized_mac(mac: str) -> bool:
    """Check IEEE 802 locally-administered bit (bit 1 of first octet)."""
    try:
        first_octet = int(mac.split(":")[0], 16)
        return (first_octet & 0x02) != 0
    except Exception:
        return False


async def resolve_vendor(mac: str) -> str:
    """Resolve IEEE OUI vendor asynchronously without blocking or colliding with the running event loop."""
    try:
        return await mac_resolver.lookup(mac)
    except Exception:
        return "Randomized / Private MAC" if is_randomized_mac(mac) else "Unknown Vendor"


def estimate_distance(rssi: float, protocol: str = "Wi-Fi", n: float = 2.7) -> float:
    if not math.isfinite(rssi):
        return 10.0
    tx_power = RSSI_TX_POWER_BT if protocol == "Bluetooth" else RSSI_TX_POWER_WIFI
    if rssi >= tx_power:
        return 1.0
    exponent = max(-2.0, min(6.0, (tx_power - rssi) / (10 * n)))
    return round(math.pow(10, exponent), 2)


def _compute_record_hash(
    prev_hash: str,
    ts: str,
    priority: int,
    severity: str,
    mitre_id: str,
    source: str,
    title: str,
    detail: str,
) -> str:
    canonical = json.dumps(
        [prev_hash, ts, priority, severity, mitre_id, source, title, detail],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    async with _get_db_lock():
        async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
            await conn.execute("PRAGMA journal_mode=WAL;")
            await conn.execute("PRAGMA busy_timeout=15000;")
            await conn.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    mac TEXT PRIMARY KEY,
                    protocol TEXT,
                    name TEXT,
                    vendor TEXT,
                    trust_status TEXT DEFAULT 'UNKNOWN',
                    first_seen TEXT,
                    last_seen TEXT,
                    seen_count INTEGER DEFAULT 1,
                    avg_rssi REAL,
                    distance_m REAL,
                    security_info TEXT DEFAULT 'Unknown'
                )
                """
            )
            async with conn.execute("PRAGMA table_info(devices)") as cur:
                cols = {r[1] for r in await cur.fetchall()}
            if "security_info" not in cols:
                await conn.execute("ALTER TABLE devices ADD COLUMN security_info TEXT DEFAULT 'Unknown'")

            await conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    priority_score INTEGER,
                    severity TEXT,
                    mitre_id TEXT,
                    source TEXT,
                    title TEXT,
                    detail TEXT,
                    prev_hash TEXT,
                    record_hash TEXT,
                    acknowledged INTEGER DEFAULT 0
                )
                """
            )
            async with conn.execute("PRAGMA table_info(alerts)") as cur:
                acols = {r[1] for r in await cur.fetchall()}
            if "acknowledged" not in acols:
                await conn.execute("ALTER TABLE alerts ADD COLUMN acknowledged INTEGER DEFAULT 0")
            await conn.commit()


async def upsert_device(
    mac: str,
    protocol: str,
    name: str,
    rssi: float,
    security_info: str = "Unknown",
    default_trust: str = "UNKNOWN",
) -> tuple[str, str]:
    safe_rssi = float(rssi) if math.isfinite(rssi) else -70.0
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    dist = estimate_distance(safe_rssi, protocol)
    vendor = await resolve_vendor(mac)

    async with _get_db_lock():
        async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
            await conn.execute("PRAGMA busy_timeout=15000;")
            await conn.execute("BEGIN IMMEDIATE;")
            try:
                async with conn.execute(
                    "SELECT seen_count, avg_rssi, trust_status, name, security_info FROM devices WHERE mac = ?",
                    (mac,),
                ) as cur:
                    row = await cur.fetchone()

                if row:
                    count, old_rssi, status, old_name, old_sec = row
                    safe_count = max(0, int(count or 0))
                    base_rssi = float(old_rssi) if (old_rssi is not None and math.isfinite(old_rssi)) else safe_rssi
                    new_count = safe_count + 1
                    new_rssi = round(((base_rssi * safe_count) + safe_rssi) / new_count, 2)
                    final_name = old_name if (name in ("<Hidden>", "Unknown", "") and old_name) else name
                    final_sec = old_sec if (security_info == "Unknown" and old_sec) else security_info
                    await conn.execute(
                        """
                        UPDATE devices
                        SET name=?, vendor=?, last_seen=?, seen_count=?, avg_rssi=?, distance_m=?, security_info=?
                        WHERE mac=?
                        """,
                        (final_name, vendor, now, new_count, new_rssi, dist, final_sec, mac),
                    )
                else:
                    status = default_trust
                    await conn.execute(
                        """
                        INSERT INTO devices (mac, protocol, name, vendor, trust_status, first_seen, last_seen, seen_count, avg_rssi, distance_m, security_info)
                        VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                        """,
                        (mac, protocol, name, vendor, status, now, now, safe_rssi, dist, security_info),
                    )
                if MAX_DEVICE_RETENTION > 0:
                    await conn.execute(
                        """
                        DELETE FROM devices WHERE trust_status = 'UNKNOWN' AND mac NOT IN (
                            SELECT mac FROM devices ORDER BY last_seen DESC LIMIT ?
                        )
                        """,
                        (MAX_DEVICE_RETENTION,),
                    )
                await conn.commit()
            except Exception:
                await conn.rollback()
                raise
    return status, vendor


async def set_device_trust_db(target_mac: str, status: str) -> Optional[str]:
    """Update device trust status atomically; returns protocol or None if device does not exist."""
    async with _get_db_lock():
        async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
            await conn.execute("PRAGMA busy_timeout=15000;")
            await conn.execute("BEGIN IMMEDIATE;")
            try:
                async with conn.execute("SELECT protocol FROM devices WHERE mac = ?", (target_mac,)) as cur:
                    row = await cur.fetchone()
                if row is None:
                    await conn.rollback()
                    return None
                await conn.execute("UPDATE devices SET trust_status = ? WHERE mac = ?", (status, target_mac))
                await conn.commit()
                return str(row[0] or "")
            except Exception:
                await conn.rollback()
                raise


async def sync_allowlist_trust_db(allowlisted_macs: Set[str]) -> None:
    """Ensure allowlisted MACs in devices table reflect TRUSTED status."""
    if not allowlisted_macs:
        return
    async with _get_db_lock():
        async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
            await conn.execute("PRAGMA busy_timeout=15000;")
            await conn.execute("BEGIN IMMEDIATE;")
            try:
                placeholders = ",".join("?" for _ in allowlisted_macs)
                await conn.execute(
                    f"UPDATE devices SET trust_status = 'TRUSTED' WHERE mac IN ({placeholders}) AND trust_status != 'BLOCKED'",
                    tuple(allowlisted_macs),
                )
                await conn.commit()
            except Exception:
                await conn.rollback()
                raise


async def get_wifi_device_security_db(target_mac: str) -> Optional[tuple[str, str]]:
    """Fetch (name, security_info) for a Wi-Fi device from SQLite."""
    async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
        await conn.execute("PRAGMA busy_timeout=15000;")
        async with conn.execute(
            "SELECT name, security_info FROM devices WHERE mac = ? AND protocol = 'Wi-Fi'",
            (target_mac,),
        ) as cur:
            row = await cur.fetchone()
    if not row:
        return None
    return str(row[0] or "Unknown"), str(row[1] or "Unknown")


async def get_recent_devices_for_ai(limit: int = 15) -> tuple[int, list[tuple]]:
    safe_limit = max(1, min(int(limit), 100))
    async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
        await conn.execute("PRAGMA busy_timeout=15000;")
        async with conn.execute("SELECT COUNT(*) FROM devices") as cur:
            total_row = await cur.fetchone()
        async with conn.execute(
            "SELECT mac, protocol, name, security_info, trust_status FROM devices ORDER BY last_seen DESC LIMIT ?",
            (safe_limit,),
        ) as cur:
            rows = await cur.fetchall()
    return int(total_row[0] if total_row else 0), list(rows)


async def get_export_snapshot() -> tuple[list[tuple], list[tuple], dict]:
    """Fetch alerts, devices, and ledger verification atomically from one connection."""
    async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
        await conn.execute("PRAGMA busy_timeout=15000;")
        async with conn.execute(
            "SELECT timestamp, severity, mitre_id, title, detail FROM alerts ORDER BY priority_score DESC, id DESC LIMIT 30"
        ) as cur:
            alerts = await cur.fetchall()
        async with conn.execute(
            "SELECT mac, protocol, name, vendor, security_info, trust_status, avg_rssi, distance_m FROM devices ORDER BY last_seen DESC LIMIT 25"
        ) as cur:
            devices = await cur.fetchall()
    chain_status = await verify_ledger_chain()
    return list(alerts), list(devices), chain_status


def _validate_webhook_url(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)
        for _, _, _, _, sockaddr in infos:
            ip = ipaddress.ip_address(sockaddr[0])
            if not ip.is_global:
                return False
    except OSError:
        return False
    return True


def _send_webhook_sync(severity: str, mitre_id: str, title: str, detail: str) -> None:
    if not _validate_webhook_url(WEBHOOK_URL):
        logger.warning("Blocked webhook request to invalid or non-public URL")
        return
    try:
        with requests.Session() as sess:
            sess.trust_env = False
            resp = sess.post(
                WEBHOOK_URL,
                json={"content": f"**WIRELESS-X AI [{severity}]** (`{mitre_id}`)\n**{title}**\n{detail}"},
                timeout=3,
                allow_redirects=False,
            )
            resp.raise_for_status()
    except Exception as exc:
        logger.warning("Webhook delivery failed: %s", exc)


async def _dispatch_webhook(severity: str, mitre_id: str, title: str, detail: str) -> None:
    async with _get_webhook_sem():
        await asyncio.to_thread(_send_webhook_sync, severity, mitre_id, title, detail)


async def log_forensic_alert(
    priority: int,
    severity: str,
    mitre_id: str,
    source: str,
    title: str,
    detail: str,
    bypass_cooldown: bool = False,
    cooldown_key: str = "",
) -> None:
    key = cooldown_key or f"{source}:{title}:{detail[:35]}"
    now_ts = time.time()
    if not bypass_cooldown and now_ts - last_alert_times.get(key, 0) < ALERT_COOLDOWN_SEC:
        return
    if key in last_alert_times:
        last_alert_times.move_to_end(key)
    last_alert_times[key] = now_ts
    if len(last_alert_times) > 1000:
        cutoff = now_ts - ALERT_COOLDOWN_SEC
        for k in [k for k, t in last_alert_times.items() if t < cutoff]:
            last_alert_times.pop(k, None)
        while len(last_alert_times) > 1000:
            last_alert_times.popitem(last=False)

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    async with _get_db_lock():
        async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
            await conn.execute("PRAGMA busy_timeout=15000;")
            await conn.execute("BEGIN IMMEDIATE;")
            try:
                async with conn.execute("SELECT record_hash FROM alerts ORDER BY id DESC LIMIT 1") as cur:
                    last = await cur.fetchone()
                prev_hash = last[0] if last else GENESIS_HASH
                rec_hash = _compute_record_hash(prev_hash, ts, priority, severity, mitre_id, source, title, detail)

                await conn.execute(
                    """
                    INSERT INTO alerts (timestamp, priority_score, severity, mitre_id, source, title, detail, prev_hash, record_hash, acknowledged)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (ts, priority, severity, mitre_id, source, title, detail, prev_hash, rec_hash),
                )
                if MAX_LOG_RETENTION > 0:
                    await conn.execute(
                        """
                        DELETE FROM alerts WHERE id NOT IN (
                            SELECT id FROM alerts ORDER BY id DESC LIMIT ?
                        )
                        """,
                        (MAX_LOG_RETENTION,),
                    )
                await conn.commit()
            except Exception:
                await conn.rollback()
                raise

    if WEBHOOK_URL and severity == "CRITICAL":
        task = asyncio.create_task(_dispatch_webhook(severity, mitre_id, title, detail))
        _bg_tasks.add(task)
        task.add_done_callback(_bg_tasks.discard)


async def get_recent_alerts(limit: int = 12) -> list[dict]:
    safe_limit = max(1, min(int(limit), 1000))
    async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
        await conn.execute("PRAGMA busy_timeout=15000;")
        async with conn.execute(
            "SELECT id, timestamp, severity, mitre_id, source, title, detail, record_hash, acknowledged FROM alerts ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ) as cur:
            rows = await cur.fetchall()
    result = []
    for r in rows:
        ts_val = str(r[1] or "")
        hash_val = str(r[7] or "")
        result.append(
            {
                "id": str(r[0]),
                "timestamp": ts_val.split()[1] if " " in ts_val else ts_val,
                "severity": str(r[2] or "INFO"),
                "mitre": str(r[3] or ""),
                "source": str(r[4] or ""),
                "title": str(r[5] or ""),
                "detail": str(r[6] or ""),
                "hash": hash_val[:12],
                "acknowledged": bool(r[8]),
            }
        )
    return result


async def acknowledge_alert(alert_id: int) -> bool:
    async with _get_db_lock():
        async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
            await conn.execute("PRAGMA busy_timeout=15000;")
            async with conn.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,)) as cur:
                await conn.commit()
                return cur.rowcount > 0


async def verify_ledger_chain() -> dict:
    """Recompute every SHA-256 hash (including priority and source) and verify chain linkage."""
    checked = 0
    expected_prev: Optional[str] = None
    async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
        await conn.execute("PRAGMA busy_timeout=15000;")
        async with conn.execute(
            "SELECT id, timestamp, priority_score, severity, mitre_id, source, title, detail, prev_hash, record_hash FROM alerts ORDER BY id ASC"
        ) as cur:
            async for row in cur:
                row_id, ts, prio, sev, mitre, src, title, detail, prev_hash, rec_hash = row
                if prev_hash is None or rec_hash is None:
                    return {"valid": False, "checked": checked + 1, "broken_at_id": row_id, "reason": "null hash field"}
                if checked == 0:
                    if row_id == 1 and prev_hash != GENESIS_HASH:
                        return {"valid": False, "checked": 1, "broken_at_id": row_id, "reason": "genesis prev_hash mismatch"}
                elif prev_hash != expected_prev:
                    return {"valid": False, "checked": checked + 1, "broken_at_id": row_id, "reason": "prev_hash mismatch"}

                computed = _compute_record_hash(prev_hash, ts, prio, sev, mitre, src, title, detail)
                if computed != rec_hash:
                    return {"valid": False, "checked": checked + 1, "broken_at_id": row_id, "reason": "record_hash mismatch"}
                expected_prev = rec_hash
                checked += 1

    return {"valid": True, "checked": checked, "broken_at_id": None}


def _csv_safe(val: object) -> object:
    if isinstance(val, str) and val:
        stripped = val.lstrip(" \t\r\n")
        if val[0] in ("=", "+", "-", "@", "\t", "\r", "\n") or (stripped and stripped[0] in ("=", "+", "-", "@")):
            return f"'{val}"
    return val


async def export_devices_csv() -> str:
    async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
        await conn.execute("PRAGMA busy_timeout=15000;")
        async with conn.execute(
            "SELECT mac, protocol, name, vendor, security_info, trust_status, avg_rssi, distance_m, seen_count, first_seen, last_seen FROM devices ORDER BY last_seen DESC"
        ) as cur:
            rows = await cur.fetchall()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["MAC", "Protocol", "Name", "Vendor", "Security", "Trust", "Avg RSSI (dBm)", "Distance (m)", "Seen Count", "First Seen", "Last Seen"])
    for r in rows:
        writer.writerow([_csv_safe(c) for c in r])
    return buf.getvalue()
