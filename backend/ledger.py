import asyncio
import csv
import hashlib
import io
import math
import os
import time
from datetime import datetime, timezone
from typing import Dict

import aiosqlite
import requests
from dotenv import load_dotenv
from mac_vendor_lookup import MacLookup

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

_raw_db = os.getenv("DB_PATH", "wireless_x.db")
DB_PATH = _raw_db if os.path.isabs(_raw_db) else os.path.join(os.path.dirname(__file__), _raw_db)
ALERT_COOLDOWN_SEC = int(os.getenv("ALERT_COOLDOWN_SEC", "60"))
WEBHOOK_URL = os.getenv("WEBHOOK_URL", "").strip()
MAX_LOG_RETENTION = int(os.getenv("MAX_LOG_RETENTION", "5000"))
RSSI_TX_POWER_WIFI = float(os.getenv("RSSI_TX_POWER_WIFI", "-42.0"))
RSSI_TX_POWER_BT = float(os.getenv("RSSI_TX_POWER_BT", "-40.0"))
GENESIS_HASH = "GENESIS_WIRELESS_X_AI"

mac_resolver = MacLookup()
last_alert_times: Dict[str, float] = {}
_db_lock = asyncio.Lock()
_bg_tasks: set[asyncio.Task] = set()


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
        return await mac_resolver.async_lookup.lookup(mac)
    except Exception:
        return "Randomized / Private MAC" if is_randomized_mac(mac) else "Unknown Vendor"


def estimate_distance(rssi: float, protocol: str = "Wi-Fi", n: float = 2.7) -> float:
    tx_power = RSSI_TX_POWER_BT if protocol == "Bluetooth" else RSSI_TX_POWER_WIFI
    if rssi >= tx_power:
        return 1.0
    return round(math.pow(10, (tx_power - rssi) / (10 * n)), 2)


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
    raw_payload = f"{prev_hash}|{ts}|{priority}|{severity}|{mitre_id}|{source}|{title}|{detail}"
    return hashlib.sha256(raw_payload.encode()).hexdigest()


async def init_db() -> None:
    async with _db_lock:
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
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    dist = estimate_distance(rssi, protocol)
    vendor = await resolve_vendor(mac)

    async with _db_lock:
        async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
            await conn.execute("PRAGMA busy_timeout=15000;")
            async with conn.execute(
                "SELECT seen_count, avg_rssi, trust_status, name, security_info FROM devices WHERE mac = ?",
                (mac,),
            ) as cur:
                row = await cur.fetchone()

            if row:
                count, old_rssi, status, old_name, old_sec = row
                new_count = count + 1
                new_rssi = round(((old_rssi * count) + rssi) / new_count, 2)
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
                    (mac, protocol, name, vendor, status, now, now, rssi, dist, security_info),
                )
            await conn.commit()
    return status, vendor


def _send_webhook_sync(severity: str, mitre_id: str, title: str, detail: str) -> None:
    try:
        resp = requests.post(
            WEBHOOK_URL,
            json={"content": f"**WIRELESS-X AI [{severity}]** (`{mitre_id}`)\n**{title}**\n{detail}"},
            timeout=3,
        )
        resp.raise_for_status()
    except Exception:
        pass


async def log_forensic_alert(
    priority: int,
    severity: str,
    mitre_id: str,
    source: str,
    title: str,
    detail: str,
    bypass_cooldown: bool = False,
) -> None:
    key = f"{title}:{detail[:35]}"
    now_ts = time.time()
    if not bypass_cooldown and now_ts - last_alert_times.get(key, 0) < ALERT_COOLDOWN_SEC:
        return
    last_alert_times[key] = now_ts
    if len(last_alert_times) > 1000:
        cutoff = now_ts - ALERT_COOLDOWN_SEC
        for k in [k for k, t in last_alert_times.items() if t < cutoff]:
            last_alert_times.pop(k, None)

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    async with _db_lock:
        async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
            await conn.execute("PRAGMA busy_timeout=15000;")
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

    if WEBHOOK_URL and severity == "CRITICAL":
        task = asyncio.create_task(asyncio.to_thread(_send_webhook_sync, severity, mitre_id, title, detail))
        _bg_tasks.add(task)
        task.add_done_callback(_bg_tasks.discard)


async def get_recent_alerts(limit: int = 12) -> list[dict]:
    async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
        async with conn.execute(
            "SELECT id, timestamp, severity, mitre_id, source, title, detail, record_hash, acknowledged FROM alerts ORDER BY id DESC LIMIT ?",
            (limit,),
        ) as cur:
            rows = await cur.fetchall()
    return [
        {
            "id": str(r[0]),
            "timestamp": r[1].split()[1] if " " in r[1] else r[1],
            "severity": r[2],
            "mitre": r[3],
            "source": r[4],
            "title": r[5],
            "detail": r[6],
            "hash": r[7][:12],
            "acknowledged": bool(r[8]),
        }
        for r in rows
    ]


async def acknowledge_alert(alert_id: int) -> bool:
    async with _db_lock:
        async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
            cur = await conn.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))
            await conn.commit()
            return cur.rowcount > 0


async def verify_ledger_chain() -> dict:
    """Recompute every SHA-256 hash (including priority and source) and verify chain linkage."""
    async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
        async with conn.execute(
            "SELECT id, timestamp, priority_score, severity, mitre_id, source, title, detail, prev_hash, record_hash FROM alerts ORDER BY id ASC"
        ) as cur:
            rows = await cur.fetchall()

    expected_prev = None
    for idx, (row_id, ts, prio, sev, mitre, src, title, detail, prev_hash, rec_hash) in enumerate(rows):
        if idx == 0:
            if row_id == 1 and prev_hash != GENESIS_HASH:
                return {"valid": False, "checked": len(rows), "broken_at_id": row_id, "reason": "genesis prev_hash mismatch"}
        elif prev_hash != expected_prev:
            return {"valid": False, "checked": len(rows), "broken_at_id": row_id, "reason": "prev_hash mismatch"}

        computed = _compute_record_hash(prev_hash, ts, prio, sev, mitre, src, title, detail)
        if computed != rec_hash:
            return {"valid": False, "checked": len(rows), "broken_at_id": row_id, "reason": "record_hash mismatch"}
        expected_prev = rec_hash

    return {"valid": True, "checked": len(rows), "broken_at_id": None}


def _csv_safe(val: object) -> object:
    if isinstance(val, str) and val and val[0] in ("=", "+", "-", "@"):
        return f"'{val}"
    return val


async def export_devices_csv() -> str:
    async with aiosqlite.connect(DB_PATH, timeout=15.0) as conn:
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
