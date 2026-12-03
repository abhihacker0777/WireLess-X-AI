import asyncio
import json
import os
import re
import subprocess
from contextlib import asynccontextmanager
from datetime import datetime
from typing import List, Set

import aiosqlite
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

from ai_agents import call_gemini, purple_ai_graph  # noqa: E402
from ledger import (  # noqa: E402
    DB_PATH,
    acknowledge_alert,
    estimate_distance,
    export_devices_csv,
    get_recent_alerts,
    init_db,
    log_forensic_alert,
    upsert_device,
    verify_ledger_chain,
)
from ml_engine import (  # noqa: E402
    MLThreatDetector,
    RssiTrendTracker,
    build_threat_graph,
    cluster_randomized_macs,
)
from scanners import (  # noqa: E402
    check_bt_host_security,
    classify_sdp_risks,
    detect_bt_interface,
    ensure_hardware_alive,
    hop_and_sniff_monitor,
    scan_bluetooth_raw,
    scan_wifi_raw,
)

_BASE_DIR = os.path.dirname(__file__)


def _resolve_backend_path(env_key: str, default_name: str) -> str:
    raw = os.getenv(env_key, default_name)
    return raw if os.path.isabs(raw) else os.path.join(_BASE_DIR, raw)


SCAN_INTERVAL_SEC = int(os.getenv("SCAN_INTERVAL_SEC", "5"))
BACKEND_HOST = os.getenv("BACKEND_HOST", "0.0.0.0")
BACKEND_PORT = int(os.getenv("BACKEND_PORT", "8000"))
REPORT_PDF_FILENAME = _resolve_backend_path("REPORT_PDF_FILENAME", "WirelessX_Forensic_Report.pdf")
PCAP_CAPTURE_FILENAME = _resolve_backend_path("PCAP_CAPTURE_FILENAME", "wireless_x_live.pcap")
BTSNOOP_CAPTURE_FILENAME = _resolve_backend_path("BTSNOOP_CAPTURE_FILENAME", "wireless_x_bt.btsnoop")
PCAP_CAPTURE_DURATION_SEC = int(os.getenv("PCAP_CAPTURE_DURATION_SEC", "5"))
CORS_ORIGINS = [
    o.strip()
    for o in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if o.strip()
]
API_TOKEN = os.getenv("API_TOKEN", "").strip()
BASELINE_ALLOWLIST_PATH = os.getenv("BASELINE_ALLOWLIST_PATH", "allowlist.json")

ml_detector = MLThreatDetector()
rssi_tracker = RssiTrendTracker()


def _load_allowlist() -> Set[str]:
    path = os.path.join(os.path.dirname(__file__), BASELINE_ALLOWLIST_PATH)
    if not os.path.exists(path):
        return set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return {m.upper().strip() for m in data.get("macs", []) if isinstance(m, str)}
    except Exception:
        return set()


def _save_allowlist(macs: Set[str]) -> None:
    path = os.path.join(os.path.dirname(__file__), BASELINE_ALLOWLIST_PATH)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"macs": sorted(macs)}, f, indent=2)


def verify_api_token(authorization: str = Header(default="")) -> None:
    if not API_TOKEN:
        return
    if authorization != f"Bearer {API_TOKEN}":
        raise HTTPException(status_code=401, detail="Invalid or missing Bearer token")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await init_db()
    yield


app = FastAPI(title="WIRELESS-X AI WSOC Engine", version="3.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --- MODELS ---
class TrustUpdate(BaseModel):
    status: str  # TRUSTED | BLOCKED | UNKNOWN


class CopilotQuery(BaseModel):
    question: str
    context: str


class AllowlistPayload(BaseModel):
    macs: List[str]


class PurpleTeamRequest(BaseModel):
    test_type: str       # PMF_RESILIENCE | HANDSHAKE_AUDIT | BT_SDP_SURFACE | BT_L2CAP_AUDIT
    target_mac: str
    channel: int = 6
    authorized_owner: bool = False


# --- REST ENDPOINTS ---
@app.post("/api/devices/{mac}/trust", dependencies=[Depends(verify_api_token)])
async def set_device_trust(mac: str, body: TrustUpdate):
    target_mac = mac.upper().strip()
    new_status = body.status.upper().strip()
    if new_status not in ("TRUSTED", "BLOCKED", "UNKNOWN"):
        raise HTTPException(status_code=400, detail="Invalid trust status")

    async with aiosqlite.connect(DB_PATH) as conn:
        async with conn.execute("SELECT protocol FROM devices WHERE mac=?", (target_mac,)) as cur:
            row = await cur.fetchone()
        await conn.execute("UPDATE devices SET trust_status=? WHERE mac=?", (new_status, target_mac))
        await conn.commit()

    # Real SOAR enforcement for Bluetooth devices via BlueZ bluetoothctl
    bt_enforced = False
    if row and row[0] == "Bluetooth" and re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", target_mac):
        cmd_action = "block" if new_status == "BLOCKED" else "unblock"
        proc = await asyncio.to_thread(
            subprocess.run,
            ["sudo", "-n", "bluetoothctl", cmd_action, target_mac],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        bt_enforced = proc.returncode == 0

    return {"mac": target_mac, "trust_status": new_status, "bluetoothctl_enforced": bt_enforced}


@app.get("/api/allowlist")
def get_allowlist():
    return {"macs": sorted(_load_allowlist())}


@app.post("/api/allowlist", dependencies=[Depends(verify_api_token)])
def update_allowlist(payload: AllowlistPayload):
    valid = {
        m.upper().strip()
        for m in payload.macs
        if re.fullmatch(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}", m.strip())
    }
    _save_allowlist(valid)
    return {"macs": sorted(valid), "count": len(valid)}


@app.get("/api/ledger/verify")
async def api_verify_ledger():
    return await verify_ledger_chain()


@app.post("/api/alerts/{alert_id}/ack", dependencies=[Depends(verify_api_token)])
async def api_ack_alert(alert_id: int):
    ok = await acknowledge_alert(alert_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"id": alert_id, "acknowledged": True}


@app.post("/api/copilot", dependencies=[Depends(verify_api_token)])
def ask_copilot(query: CopilotQuery):
    prompt = (
        "You are a wireless security analyst. "
        "Reply in clear, natural plain English (no markdown symbols like #, **, or code fences) "
        "with concise, actionable steps for this wireless alert:\n"
        f"Context: {query.context}\nQuestion: {query.question}"
    )
    try:
        return {"reply": call_gemini(prompt)}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Gemini API error: {exc}")


@app.post("/api/ai/purple-cycle", dependencies=[Depends(verify_api_token)])
async def run_autonomous_purple_cycle(summary: str = ""):
    if not summary.strip():
        async with aiosqlite.connect(DB_PATH) as conn:
            async with conn.execute("SELECT protocol, name, trust_status, security_info FROM devices LIMIT 15") as cur:
                rows = await cur.fetchall()
            devs = [f"{r[0]}:{r[1]}[{r[2]},{r[3]}]" for r in rows]
            async with conn.execute("SELECT COUNT(*) FROM alerts") as cur:
                alert_count = (await cur.fetchone())[0]
        summary = f"Live DB state: {len(devs)} devices ({', '.join(devs) if devs else 'none'}), {alert_count} logged alerts."
    try:
        return await asyncio.to_thread(
            purple_ai_graph.invoke,
            {
                "telemetry_summary": summary,
                "red_plan": "",
                "blue_defense": "",
                "purple_report": {},
            },
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Gemini multi-agent error: {exc}")


@app.get("/api/capture/pcap", dependencies=[Depends(verify_api_token)])
def capture_live_pcap():
    hw = ensure_hardware_alive()
    mon_iface = hw["mon_iface"] if hw["mon_online"] else hw["wifi_iface"]
    pcap_file = PCAP_CAPTURE_FILENAME
    proc = subprocess.run(
        ["tshark", "-i", mon_iface, "-a", f"duration:{PCAP_CAPTURE_DURATION_SEC}", "-w", pcap_file],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or not os.path.exists(pcap_file):
        raise HTTPException(
            status_code=500,
            detail=f"TShark capture failed on {mon_iface}: {proc.stderr.strip() or 'interface unavailable'}",
        )
    return FileResponse(pcap_file, media_type="application/vnd.tcpdump.pcap", filename=pcap_file)


@app.get("/api/capture/btsnoop", dependencies=[Depends(verify_api_token)])
def capture_live_btsnoop():
    hw = ensure_hardware_alive()
    if not hw["bt_online"]:
        raise HTTPException(status_code=500, detail=f"Bluetooth adapter {hw['bt_iface']} is not online")
    bt_file = BTSNOOP_CAPTURE_FILENAME
    try:
        subprocess.run(
            ["sudo", "-n", "btmon", "-i", hw["bt_iface"], "-w", bt_file],
            timeout=PCAP_CAPTURE_DURATION_SEC,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        pass
    if not os.path.exists(bt_file):
        raise HTTPException(status_code=500, detail="btmon capture failed or no HCI frames recorded")
    return FileResponse(bt_file, media_type="application/octet-stream", filename=bt_file)


@app.get("/api/export/devices.csv")
async def api_export_csv():
    csv_text = await export_devices_csv()
    return PlainTextResponse(
        csv_text,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=wireless_x_devices.csv"},
    )


@app.get("/api/report/pdf")
async def export_pdf():
    filename = REPORT_PDF_FILENAME
    async with aiosqlite.connect(DB_PATH) as conn:
        async with conn.execute(
            "SELECT timestamp, severity, mitre_id, title, detail, record_hash FROM alerts ORDER BY id DESC LIMIT 15"
        ) as cur:
            alerts = await cur.fetchall()
        async with conn.execute(
            "SELECT mac, protocol, name, vendor, trust_status, avg_rssi, distance_m, security_info FROM devices LIMIT 25"
        ) as cur:
            devices = await cur.fetchall()
    chain_status = await verify_ledger_chain()

    pdf = canvas.Canvas(filename, pagesize=A4)
    _, h = A4
    y = h - 45
    pdf.setFont("Helvetica-Bold", 15)
    pdf.drawString(40, y, "WIRELESS-X AI — Tamper-Proof Wireless Security Audit")
    y -= 18
    pdf.setFont("Helvetica", 9)
    pdf.drawString(
        40,
        y,
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Hash Chain: {'VERIFIED' if chain_status['valid'] else 'BROKEN'} ({chain_status['checked']} entries)",
    )
    y -= 28

    pdf.setFont("Helvetica-Bold", 11)
    pdf.drawString(40, y, "1. Prioritized Threats & MITRE ATT&CK® Mapping (SHA-256 Hash-Chained)")
    y -= 16
    pdf.setFont("Helvetica", 8)
    for ts, sev, mitre, title, detail, rhash in alerts:
        if y < 90:
            pdf.showPage()
            y = h - 45
        pdf.drawString(42, y, f"[{sev}] [{mitre}] {ts} — {title}: {detail[:65]}")
        y -= 11
        pdf.drawString(52, y, f"SHA-256 Chain Hash: {rhash}")
        y -= 15

    y -= 14
    pdf.setFont("Helvetica-Bold", 11)
    pdf.drawString(40, y, "2. Active Wireless Device Inventory & Security Posture")
    y -= 16
    pdf.setFont("Helvetica", 8)
    for mac, proto, name, vendor, trust, rssi, dist, sec in devices:
        if y < 70:
            pdf.showPage()
            y = h - 45
        pdf.drawString(42, y, f"{proto} | {mac} ({vendor[:16]}) | {name[:16]} | {sec} | {trust} | {rssi} dBm (~{dist}m)")
        y -= 13

    pdf.save()
    return FileResponse(filename, media_type="application/pdf", filename=filename)


@app.post("/api/purpleteam/execute", dependencies=[Depends(verify_api_token)])
async def execute_purple_team_test(req: PurpleTeamRequest):
    if not req.authorized_owner:
        return {"status": "BLOCKED", "reason": "Authorization required. Only test your own owned router/phone."}

    target = req.target_mac.upper().strip()
    if not re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", target):
        return {"status": "ERROR", "reason": "Invalid MAC address format."}

    ts = datetime.now().strftime("%H:%M:%S")

    if req.test_type == "PMF_RESILIENCE":
        hw = await asyncio.to_thread(ensure_hardware_alive)
        live_ap = None
        if hw["wifi_online"]:
            aps = await asyncio.to_thread(scan_wifi_raw, hw["wifi_iface"])
            live_ap = next((a for a in aps if a["bssid"] == target), None)

        if live_ap:
            sec = live_ap["security_info"]
            source_mode = f"Live beacon scan on {hw['wifi_iface']}"
        else:
            async with aiosqlite.connect(DB_PATH) as conn:
                async with conn.execute("SELECT name, security_info FROM devices WHERE mac=?", (target,)) as cur:
                    row = await cur.fetchone()
            if not row:
                return {
                    "timestamp": ts,
                    "status": "NOT_FOUND",
                    "reason": f"Target {target} not seen in live scan or device ledger.",
                }
            sec = row[1] if row[1] else "Unknown"
            source_mode = "Cached scan ledger (AP not currently in range)"

        protected = "PMF-Capable" in sec or "PMF-Required" in sec or "WPA3" in sec
        await log_forensic_alert(
            priority=94,
            severity="HIGH",
            mitre_id="T1464",
            source="Wi-Fi PMF Audit",
            title="802.11w PMF Posture Verified",
            detail=f"Audited {target} via {source_mode}: {sec}",
            bypass_cooldown=True,
        )
        return {
            "timestamp": ts,
            "audit_action": f"802.11w PMF RSN Capability Audit on {target}",
            "verification_source": source_mode,
            "target_posture": sec,
            "pmf_protected": protected,
            "remediation": "PMF active; no action needed." if protected else "Enable 802.11w Protected Management Frames (PMF) on your router.",
        }

    elif req.test_type == "HANDSHAKE_AUDIT":
        hw = await asyncio.to_thread(ensure_hardware_alive)
        mon_iface = hw["mon_iface"] if hw["mon_online"] else hw["wifi_iface"]
        pcap_out = os.path.join(_BASE_DIR, f"handshake_audit_{target.replace(':', '')}.pcap")
        cap_proc = await asyncio.to_thread(
            subprocess.run,
            ["tshark", "-i", mon_iface, "-a", "duration:4", "-f", f"ether host {target}", "-w", pcap_out],
            capture_output=True,
            text=True,
        )
        if cap_proc.returncode != 0 or not os.path.exists(pcap_out):
            return {
                "timestamp": ts,
                "status": "ERROR",
                "reason": f"tshark capture failed on {mon_iface}: {cap_proc.stderr.strip() or 'interface unavailable'}",
            }
        eapol_proc = await asyncio.to_thread(
            subprocess.run,
            ["tshark", "-r", pcap_out, "-Y", "eapol"],
            capture_output=True,
            text=True,
        )
        eapol_count = len([ln for ln in eapol_proc.stdout.splitlines() if ln.strip()])
        await log_forensic_alert(
            priority=91,
            severity="MEDIUM",
            mitre_id="T1040",
            source="Wi-Fi EAPOL Audit",
            title="Authorized Handshake Capture Audit",
            detail=f"Captured {eapol_count} EAPOL frames on {target} -> saved {os.path.basename(pcap_out)}",
            bypass_cooldown=True,
        )
        return {
            "timestamp": ts,
            "audit_action": f"4-Second EAPOL Handshake Audit on {target}",
            "eapol_frames_captured": eapol_count,
            "forensic_artifact": os.path.basename(pcap_out),
            "ledger_recorded": True,
        }

    elif req.test_type == "BT_SDP_SURFACE":
        try:
            sdp_proc = await asyncio.to_thread(
                subprocess.run,
                ["sdptool", "browse", target],
                capture_output=True,
                text=True,
                timeout=6,
            )
            if sdp_proc.returncode != 0 and not sdp_proc.stdout.strip():
                return {
                    "timestamp": ts,
                    "status": "ERROR",
                    "reason": f"sdptool failed: {sdp_proc.stderr.strip() or 'device unreachable or BlueZ compat mode needed'}",
                }
            services = [
                ln.strip()
                for ln in sdp_proc.stdout.splitlines()
                if "Service Name:" in ln or "Protocol:" in ln
            ][:6]
        except Exception as exc:
            return {"timestamp": ts, "status": "ERROR", "reason": f"sdptool error: {exc}"}

        high_risk = classify_sdp_risks(services)
        await log_forensic_alert(
            priority=92 if high_risk else 89,
            severity="HIGH",
            mitre_id="T1420",
            source="Bluetooth SDP Audit",
            title="Bluetooth SDP Attack-Surface Scan",
            detail=f"Enumerated {len(services)} exposed profile(s) on {target}" + (f" — Risks: {', '.join(high_risk)}" if high_risk else ""),
            bypass_cooldown=True,
        )
        return {
            "timestamp": ts,
            "audit_action": f"Active SDP Profile Enumeration on {target}",
            "exposed_profiles": services if services else ["No unauthenticated SDP profiles exposed"],
            "high_risk_profiles": high_risk,
            "ledger_recorded": True,
        }

    elif req.test_type == "BT_L2CAP_AUDIT":
        bt_iface = detect_bt_interface()
        try:
            ping_proc = await asyncio.to_thread(
                subprocess.run,
                ["sudo", "-n", "l2ping", "-i", bt_iface, "-c", "2", "-t", "2", target],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if ping_proc.returncode != 0 and "bytes from" not in ping_proc.stdout and "sudo:" in ping_proc.stderr.lower():
                return {"timestamp": ts, "status": "ERROR", "reason": ping_proc.stderr.strip()}
            alive = "bytes from" in ping_proc.stdout
        except Exception as exc:
            return {"timestamp": ts, "status": "ERROR", "reason": f"l2ping error: {exc}"}

        await log_forensic_alert(
            priority=85,
            severity="MEDIUM",
            mitre_id="T1420",
            source="Bluetooth L2CAP Audit",
            title="Bluetooth L2CAP Reachability Audit",
            detail=f"L2CAP Echo probe to {target} -> {'Responded' if alive else 'Blocked/Non-discoverable'}",
            bypass_cooldown=True,
        )
        return {
            "timestamp": ts,
            "audit_action": f"L2CAP Echo Resilience Check on {target}",
            "device_responded": alive,
            "ledger_recorded": True,
        }

    return {"status": "ERROR", "reason": "Unknown test_type"}


# --- REAL-TIME ASYNC WEBSOCKET STREAM ---
@app.websocket("/ws/telemetry")
async def telemetry_ws(websocket: WebSocket, token: str = ""):
    if API_TOKEN:
        auth_hdr = websocket.headers.get("authorization", "")
        if token != API_TOKEN and auth_hdr != f"Bearer {API_TOKEN}":
            await websocket.close(code=1008)
            return
    await websocket.accept()
    try:
        while True:
            hw_status = await asyncio.to_thread(ensure_hardware_alive)
            bt_iface = hw_status["bt_iface"]
            wifi_iface = hw_status["wifi_iface"]
            mon_iface = hw_status["mon_iface"] if hw_status["mon_online"] else wifi_iface
            allowlist = _load_allowlist()

            bt_raw = await asyncio.to_thread(scan_bluetooth_raw, bt_iface)
            wifi_raw = await asyncio.to_thread(scan_wifi_raw, wifi_iface)
            sniff_res = await asyncio.to_thread(hop_and_sniff_monitor, mon_iface)
            bt_host_sec = await asyncio.to_thread(check_bt_host_security, bt_iface) if hw_status["bt_online"] else {"discoverable": False, "auth_enabled": True}

            deauth_count = sniff_res["deauth_count"]
            uncloaked = sniff_res["uncloaked_ssids"]
            associations = sniff_res["associations"]

            all_devices: List[dict] = []
            seen_macs: Set[str] = set()

            for b in bt_raw:
                default_trust = "TRUSTED" if b["mac"] in allowlist else "UNKNOWN"
                status, vendor = await upsert_device(b["mac"], "Bluetooth", b["name"], b["rssi"], b["security"], default_trust)
                seen_macs.add(b["mac"])
                all_devices.append({
                    "mac": b["mac"],
                    "protocol": "Bluetooth",
                    "name": b["name"],
                    "vendor": vendor,
                    "rssi": b["rssi"],
                    "distance": estimate_distance(b["rssi"], "Bluetooth"),
                    "trend": rssi_tracker.update(b["mac"], b["rssi"]),
                    "trust": status,
                    "security": b["security"],
                })

            for w in wifi_raw:
                bssid = w["bssid"]
                ssid = uncloaked.get(bssid, w["ssid"]) if w["ssid"] == "<Hidden>" else w["ssid"]
                default_trust = "TRUSTED" if bssid in allowlist else "UNKNOWN"
                status, vendor = await upsert_device(bssid, "Wi-Fi", ssid, w["signal"], w["security_info"], default_trust)
                seen_macs.add(bssid)
                all_devices.append({
                    "mac": bssid,
                    "protocol": "Wi-Fi",
                    "name": ssid,
                    "vendor": vendor,
                    "channel": w["channel"],
                    "rssi": w["signal"],
                    "distance": estimate_distance(w["signal"], "Wi-Fi"),
                    "trend": rssi_tracker.update(bssid, w["signal"]),
                    "trust": status,
                    "security": w["security_info"],
                })

            # Add client devices discovered via 802.11 Probe Requests
            for c_dev in sniff_res["probe_clients"]:
                cmac = c_dev["mac"]
                if cmac in seen_macs:
                    continue
                default_trust = "TRUSTED" if cmac in allowlist else "UNKNOWN"
                name = f"Client Probe: {c_dev['ssid']}"
                status, vendor = await upsert_device(cmac, "Wi-Fi", name, c_dev["rssi"], "Client Probe (802.11)", default_trust)
                seen_macs.add(cmac)
                all_devices.append({
                    "mac": cmac,
                    "protocol": "Wi-Fi",
                    "name": name,
                    "vendor": vendor,
                    "channel": c_dev["channel"],
                    "rssi": c_dev["rssi"],
                    "distance": estimate_distance(c_dev["rssi"], "Wi-Fi"),
                    "trend": rssi_tracker.update(cmac, c_dev["rssi"]),
                    "trust": status,
                    "security": "Client Probe (802.11)",
                })

            graph_stats = build_threat_graph(all_devices, allowlisted_macs=allowlist, associations=associations)
            cluster_stats = cluster_randomized_macs(all_devices)

            risk_score = 10 if all_devices else 0
            if bt_host_sec["discoverable"]:
                risk_score += 15
                await log_forensic_alert(
                    76,
                    "MEDIUM",
                    "T1420",
                    f"Bluetooth Host ({bt_iface})",
                    "Bluetooth Host Left Discoverable (PISCAN)",
                    f"Local adapter {bt_iface} is discoverable; disable PISCAN when not pairing",
                )

            if deauth_count > 5:
                risk_score += 35
                target_summary = ", ".join(
                    f"BSSID {t['bssid']} -> Client {t['target_client']} (transmitter ~{estimate_distance(t['rssi'], 'Wi-Fi')}m)"
                    for t in sniff_res.get("deauth_targets", [])[:3]
                ) or "broadcast"
                await log_forensic_alert(
                    92,
                    "CRITICAL",
                    "T1464",
                    "TShark 802.11",
                    "Wi-Fi Deauthentication Flood",
                    f"Detected {deauth_count} deauth/disassoc frames on {mon_iface} (Ch {sniff_res['channel']}): {target_summary}",
                )

            if sniff_res.get("auth_assoc_count", 0) > 20:
                risk_score += 25
                await log_forensic_alert(
                    86,
                    "HIGH",
                    "T1464",
                    "TShark 802.11",
                    "Wi-Fi Auth / Association Flood",
                    f"Detected {sniff_res['auth_assoc_count']} auth/assoc frames/sec on {mon_iface} (Ch {sniff_res['channel']})",
                )

            if sniff_res.get("beacon_ssid_count", 0) > 25:
                risk_score += 25
                await log_forensic_alert(
                    84,
                    "HIGH",
                    "T1464",
                    "TShark 802.11",
                    "Wi-Fi Beacon Flood / Fake SSID Spam",
                    f"Detected {sniff_res['beacon_ssid_count']} distinct beacon SSIDs in 1s on Ch {sniff_res['channel']}",
                )

            for kb in sniff_res.get("karma_bssids", []):
                risk_score += 35
                await log_forensic_alert(
                    93,
                    "CRITICAL",
                    "T1465",
                    "TShark 802.11",
                    "KARMA / Rogue Probe-Response Baiting",
                    f"BSSID {kb['bssid']} answered probes for multiple SSIDs: {', '.join(kb['ssids'][:4])}",
                )

            if sniff_res.get("csa_count", 0) > 5:
                risk_score += 20
                await log_forensic_alert(
                    81,
                    "HIGH",
                    "T1464",
                    "TShark 802.11",
                    "Channel Switch Announcement (CSA) Abuse",
                    f"Detected {sniff_res['csa_count']} action/CSA frames on Ch {sniff_res['channel']}",
                )

            if sniff_res.get("eapol_count", 0) > 12:
                risk_score += 15
                await log_forensic_alert(
                    74,
                    "MEDIUM",
                    "T1040",
                    "TShark 802.11",
                    "Abnormal EAPOL Handshake Burst",
                    f"Captured {sniff_res['eapol_count']} EAPOL frames/sec on Ch {sniff_res['channel']}",
                )

            for et in graph_stats["evil_twin_ssids"]:
                risk_score += 40
                await log_forensic_alert(
                    95,
                    "CRITICAL",
                    "T1465",
                    "NetworkX Graph Correlation",
                    "Evil Twin / Security Downgrade Detected",
                    f"SSID '{et['ssid']}' across {et['bssid_count']} BSSIDs with mismatched security/OUI ({', '.join(et['securities'])})",
                )

            wifi_count = sum(1 for d in all_devices if d["protocol"] == "Wi-Fi")
            for dev in all_devices:
                if dev["trust"] == "TRUSTED":
                    continue
                sec = dev.get("security", "")
                if dev["protocol"] == "Wi-Fi" and ("WPS" in sec or "TKIP" in sec or "WEP" in sec):
                    risk_score += 12
                    await log_forensic_alert(
                        75,
                        "MEDIUM",
                        "T1040",
                        "Wi-Fi Security Audit",
                        "Weak Wi-Fi Cipher / WPS Exposure",
                        f"{dev['mac']} ({dev['name']}) advertises {sec}",
                    )
                ml_risk = ml_detector.observe_and_score(
                    dev["rssi"],
                    wifi_count * 10,
                    1 if dev["trust"] == "UNKNOWN" else 0,
                    dev["distance"],
                )
                if dev["distance"] < 2.0:
                    risk_score += 20
                    await log_forensic_alert(
                        82,
                        "HIGH",
                        "T1464",
                        dev["protocol"],
                        "Close-Proximity Unknown Node",
                        f"{dev['mac']} ({dev['name']}) detected at ~{dev['distance']}m ({dev['trend']})",
                    )
                elif ml_risk > 70:
                    risk_score += 15
                    await log_forensic_alert(
                        ml_risk,
                        "MEDIUM",
                        "T1040",
                        dev["protocol"],
                        "ML Signal/Behavior Anomaly",
                        f"PyOD/IsolationForest flagged {dev['mac']} (Anomaly Score: {ml_risk})",
                    )

            recent_alerts = await get_recent_alerts(12)

            wifi_devs = [d for d in all_devices if d["protocol"] == "Wi-Fi"]
            bt_count = sum(1 for d in all_devices if d["protocol"] == "Bluetooth")
            channels = list(range(1, 14)) + sorted({d["channel"] for d in wifi_devs if d.get("channel", 0) > 14})
            spectrum = []
            for ch in channels:
                w_load = sum(
                    max(0, int(100 + w["rssi"]))
                    for w in wifi_devs
                    if (abs(w.get("channel", 0) - ch) <= 2 if ch <= 14 else w.get("channel") == ch)
                )
                spectrum.append({
                    "channel": f"Ch {ch}",
                    "wifiCongestion": min(w_load, 100),
                    "btActivity": min(bt_count * 8, 100) if ch <= 14 else 0,
                })

            await websocket.send_json({
                "riskScore": min(risk_score, 100),
                "hardware": hw_status,
                "alerts": recent_alerts,
                "spectrum": spectrum,
                "devices": all_devices,
                "analytics": {
                    "graph": graph_stats,
                    "clusters": cluster_stats,
                    "activeChannel": sniff_res["channel"],
                },
            })
            await asyncio.sleep(SCAN_INTERVAL_SEC)
    except WebSocketDisconnect:
        pass


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host=BACKEND_HOST, port=BACKEND_PORT)
