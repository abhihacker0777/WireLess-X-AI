import os
import re
import subprocess
import threading
from typing import Dict, List

from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$")
_BT_IFACE_RE = re.compile(r"^hci\d+$")
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")
_CTRL_BIDI_RE = re.compile(r"[\x00-\x1f\x7f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_BTMGMT_FOUND_RE = re.compile(r"dev_found:\s+([0-9A-Fa-f:]{17})\s+type\s+([A-Za-z0-9 _-]{1,32})\s+rssi\s+(-?\d+)")
HIDDEN_SSID = "<Hidden>"


def sanitize_label(value: str, max_len: int = 64) -> str:
    return _CTRL_BIDI_RE.sub("", str(value or "")).strip()[:max_len]


def _valid_iface(iface: str) -> str:
    return iface if _IFACE_RE.fullmatch(iface or "") else ""


def _run_cmd(args: List[str], timeout: int = 5) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return subprocess.CompletedProcess(args=args, returncode=1, stdout="", stderr="")


BT_INTERFACE = os.getenv("BT_INTERFACE", "auto").strip()
WIFI_INTERFACE = os.getenv("WIFI_INTERFACE", "auto").strip()
WIFI_MON_INTERFACE = os.getenv("WIFI_MON_INTERFACE", "auto").strip()
_parsed_channels = [
    int(c.strip())
    for c in os.getenv("CHANNEL_HOP_LIST", "1,6,11,36,44,149,157").split(",")
    if c.strip().isascii() and c.strip().isdigit() and 1 <= int(c.strip()) <= 196
]
CHANNEL_HOP_LIST = _parsed_channels or [1, 6, 11, 36, 44, 149, 157]

_hop_index = 0
_hop_lock = threading.Lock()


def decode_bt_cod(cod_hex: str) -> str:
    """Decode 24-bit Bluetooth Class of Device (CoD) hex string into a human-readable category."""
    try:
        cod = int(cod_hex, 16)
    except ValueError:
        return "Bluetooth Device"

    major = (cod >> 8) & 0x1F
    minor = (cod >> 2) & 0x3F
    if major == 1:
        return "Laptop / Desktop"
    if major == 2:
        return "Smartphone" if minor == 3 else "Mobile Phone"
    if major == 3:
        return "Network Access Point"
    if major == 4:
        return "Audio / Headset"
    if major == 5:
        return "HID / Peripheral"
    if major == 6:
        return "Imaging / Printer"
    if major == 7:
        return "Wearable"
    if major == 8:
        return "Toy / Controller"
    if major == 9:
        return "Health Sensor"
    return f"Bluetooth ({cod_hex})"


def detect_bt_interface() -> str:
    if BT_INTERFACE and BT_INTERFACE != "auto" and _BT_IFACE_RE.fullmatch(BT_INTERFACE):
        return BT_INTERFACE
    proc = _run_cmd(["hciconfig"], timeout=5)
    found = re.findall(r"^(hci\d+):", proc.stdout, re.MULTILINE)
    return found[0] if found else "hci0"


def detect_wifi_interfaces() -> tuple[str, str]:
    if WIFI_INTERFACE and WIFI_INTERFACE != "auto" and _valid_iface(WIFI_INTERFACE):
        wifi_iface = WIFI_INTERFACE
    else:
        proc = _run_cmd(["iw", "dev"], timeout=5)
        ifaces = [
            m for m in re.findall(r"Interface\s+(\S+)", proc.stdout)
            if not m.endswith("mon") and _valid_iface(m)
        ]
        external = [i for i in ifaces if i != "wlan0"]
        if external:
            wifi_iface = external[0]
        elif ifaces:
            wifi_iface = ifaces[0]
        else:
            wifi_iface = "wlan1"

    if WIFI_MON_INTERFACE and WIFI_MON_INTERFACE != "auto" and _valid_iface(WIFI_MON_INTERFACE):
        mon_iface = WIFI_MON_INTERFACE
    else:
        mon_iface = f"{wifi_iface[:12]}mon"
    return wifi_iface, mon_iface


def _ensure_bt_alive(bt_iface: str) -> bool:
    if not _BT_IFACE_RE.fullmatch(bt_iface):
        return False
    bt_out = _run_cmd(["hciconfig", bt_iface], timeout=5).stdout
    if "UP RUNNING" in bt_out:
        return True
    _run_cmd(["sudo", "-n", "hciconfig", bt_iface, "up"], timeout=5)
    return "UP RUNNING" in _run_cmd(["hciconfig", bt_iface], timeout=5).stdout


def _ensure_wifi_alive(wifi_iface: str, mon_iface: str) -> tuple[bool, bool]:
    wifi_ok = False
    if _valid_iface(wifi_iface):
        wifi_ok = "Interface" in _run_cmd(["iw", "dev", wifi_iface, "info"], timeout=5).stdout
        if wifi_ok:
            _run_cmd(["sudo", "-n", "ip", "link", "set", wifi_iface, "up"], timeout=5)
            if wifi_iface != "wlan0":
                _run_cmd(["sudo", "-n", "nmcli", "device", "set", wifi_iface, "managed", "no"], timeout=5)

    mon_ok = False
    if _valid_iface(mon_iface):
        mon_out = _run_cmd(["iw", "dev", mon_iface, "info"], timeout=5).stdout
        mon_ok = "Interface" in mon_out and "type monitor" in mon_out
        if wifi_ok and not mon_ok and _valid_iface(wifi_iface):
            _run_cmd(["sudo", "-n", "iw", "dev", wifi_iface, "interface", "add", mon_iface, "type", "monitor"], timeout=5)
            _run_cmd(["sudo", "-n", "ip", "link", "set", mon_iface, "up"], timeout=5)
            mon_out2 = _run_cmd(["iw", "dev", mon_iface, "info"], timeout=5).stdout
            mon_ok = "Interface" in mon_out2 and "type monitor" in mon_out2
    return wifi_ok, mon_ok


def ensure_hardware_alive() -> dict:
    bt_iface = detect_bt_interface()
    wifi_iface, mon_iface = detect_wifi_interfaces()
    bt_ok = _ensure_bt_alive(bt_iface)
    wifi_ok, mon_ok = _ensure_wifi_alive(wifi_iface, mon_iface)

    return {
        "bt_online": bt_ok,
        "wifi_online": wifi_ok,
        "mon_online": mon_ok,
        "bt_iface": bt_iface,
        "wifi_iface": wifi_iface,
        "mon_iface": mon_iface,
    }


def check_bt_host_security(bt_iface: str) -> dict:
    """Audit local Bluetooth adapter for discoverable mode (PISCAN) and link authentication."""
    if not _BT_IFACE_RE.fullmatch(bt_iface):
        return {"discoverable": False, "auth_enabled": False}
    out = _run_cmd(["hciconfig", bt_iface], timeout=5).stdout
    discoverable = "PISCAN" in out or "ISCAN" in out
    auth_enabled = "AUTH" in out and "NOAUTH" not in out
    return {"discoverable": discoverable, "auth_enabled": auth_enabled}


def classify_sdp_risks(services: List[str]) -> List[str]:
    """Flag high-risk Bluetooth Classic profiles (OBEX, RFCOMM/Serial, HID)."""
    risks: List[str] = []
    joined = " | ".join(services).upper()
    if "OBEX" in joined or "OBJECT PUSH" in joined or "FILE TRANSFER" in joined:
        risks.append("OBEX exposed (Bluesnarfing/Bluejacking risk)")
    if "RFCOMM" in joined or "SERIAL" in joined or "DIAL-UP" in joined:
        risks.append("Serial/RFCOMM exposed (Bluebugging risk)")
    if "HID" in joined or "HUMAN INTERFACE" in joined:
        risks.append("HID profile exposed (Keystroke injection risk)")
    return risks


def _scan_btmgmt(bt_iface: str) -> Dict[str, dict]:
    devices: Dict[str, dict] = {}
    bt_idx = bt_iface.removeprefix("hci")
    btmgmt_proc = _run_cmd(["sudo", "-n", "btmgmt", "--index", bt_idx, "find"], timeout=12)
    cur_mac = None
    for raw_line in btmgmt_proc.stdout.splitlines():
        line = raw_line.strip()
        if "dev_found:" in line:
            m_found = _BTMGMT_FOUND_RE.search(line)
            if not m_found:
                cur_mac = None
                continue
            cur_mac = m_found.group(1).upper()
            dev_type = sanitize_label(m_found.group(2), 32)
            prev_name = devices.get(cur_mac, {}).get("name")
            default_name = f"BT ({dev_type})"
            devices[cur_mac] = {
                "mac": cur_mac,
                "name": prev_name if (prev_name and not prev_name.startswith("BT (")) else default_name,
                "rssi": float(m_found.group(3)),
                "security": dev_type,
            }
        elif cur_mac and line.startswith(("name ", "short name ")):
            clean_name = sanitize_label(line.split("name ", 1)[1].strip(), 64)
            if clean_name:
                devices[cur_mac]["name"] = clean_name
    return devices


def _scan_hcitool_inq(bt_iface: str) -> Dict[str, dict]:
    devices: Dict[str, dict] = {}
    inq_proc = _run_cmd(["hcitool", "-i", bt_iface, "inq", "--flush"], timeout=15)
    for line in inq_proc.stdout.splitlines()[1:]:
        parts = line.strip().split()
        if parts and _MAC_RE.fullmatch(parts[0]):
            mac = parts[0].upper()
            m_cod = re.search(r"class:\s*(0x[0-9a-fA-F]+)", line)
            cod = m_cod.group(1) if m_cod else "0x000000"
            devices[mac] = {
                "mac": mac,
                "name": decode_bt_cod(cod),
                "rssi": -60.0,
                "security": "Bluetooth Classic",
            }
    return devices


def scan_bluetooth_raw(bt_iface: str) -> List[dict]:
    """Scan Bluetooth Classic + BLE via btmgmt find (with real RSSI), falling back to hcitool inq."""
    if not _BT_IFACE_RE.fullmatch(bt_iface):
        return []
    devices = _scan_btmgmt(bt_iface)
    if not devices:
        devices = _scan_hcitool_inq(bt_iface)
    return list(devices.values())


def _freq_to_channel(freq_mhz: int) -> int:
    if 2412 <= freq_mhz <= 2484:
        return 14 if freq_mhz == 2484 else (freq_mhz - 2407) // 5
    if 5180 <= freq_mhz <= 5885:
        return (freq_mhz - 5000) // 5
    if freq_mhz == 5935:
        return 2
    if 5955 <= freq_mhz <= 7115:
        return (freq_mhz - 5950) // 5
    return 1


def _finalize_wifi_ap(ap: dict) -> dict:
    if ap.get("has_sae"):
        sec = "WPA3-SAE (PMF-Required)"
    elif ap.get("mfp_required"):
        sec = "WPA2 (PMF-Required)"
    elif ap.get("mfp_capable"):
        sec = "WPA2 (PMF-Capable)"
    elif ap.get("has_rsn"):
        sec = "WPA2 (No PMF)"
    elif ap.get("has_wpa"):
        sec = "WPA1 (Legacy)"
    elif ap.get("has_wep"):
        sec = "WEP (Insecure)"
    else:
        sec = "Open / Unencrypted"

    flags: List[str] = []
    if ap.get("has_wps"):
        flags.append("WPS")
    if ap.get("has_tkip"):
        flags.append("TKIP")
    if flags:
        sec = f"{sec} [{', '.join(flags)}]"
    ap["security_info"] = sec
    return ap


def _parse_wifi_ap_metadata(cur: dict, line: str) -> None:
    if line.startswith("freq:"):
        m_freq = re.search(r"freq:\s*(\d+(?:\.\d+)?)", line)
        if m_freq:
            cur["channel"] = _freq_to_channel(int(float(m_freq.group(1))))
    elif line.startswith("signal:"):
        m_sig = re.search(r"(-?\d{1,3}(?:\.\d+)?)\s*dBm", line)
        if m_sig:
            cur["signal"] = float(m_sig.group(1))
    elif "primary channel:" in line:
        m_ch = re.search(r"primary channel:\s*(\d+)", line)
        if m_ch:
            cur["channel"] = int(m_ch.group(1))
    elif line.startswith("SSID:"):
        raw_ssid = line.split(":", 1)[1].strip()
        cur["ssid"] = HIDDEN_SSID if (not raw_ssid or raw_ssid.replace("\\x00", "") == "") else (sanitize_label(raw_ssid, 64) or HIDDEN_SSID)


def _parse_wifi_ap_security(cur: dict, line: str) -> None:
    if line.startswith("capability:") and "Privacy" in line:
        cur["has_wep"] = True
    for prefix, key in (("RSN:", "has_rsn"), ("WPA:", "has_wpa"), ("WPS:", "has_wps")):
        if line.startswith(prefix):
            cur[key] = True
    for token, key in (("SAE", "has_sae"), ("MFP-required", "mfp_required"), ("MFP-capable", "mfp_capable"), ("TKIP", "has_tkip"), ("WEP", "has_wep")):
        if token in line:
            cur[key] = True


def _parse_wifi_ap_line(cur: dict, line: str) -> None:
    _parse_wifi_ap_metadata(cur, line)
    _parse_wifi_ap_security(cur, line)


def scan_wifi_raw(interface: str) -> List[dict]:
    """Scan 2.4 GHz, 5 GHz & 6 GHz Wi-Fi APs and parse RSN/WPA/WPA3/802.11w PMF, WPS, and legacy ciphers."""
    if not _valid_iface(interface):
        return []
    proc = _run_cmd(["sudo", "-n", "iw", "dev", interface, "scan"], timeout=15)
    aps: List[dict] = []
    cur: dict = {}

    for raw_line in proc.stdout.splitlines():
        m_bss = re.match(r"^BSS\s+([0-9a-fA-F:]{17})\b", raw_line)
        if m_bss:
            if "bssid" in cur:
                aps.append(_finalize_wifi_ap(cur))
            cur = {
                "bssid": m_bss.group(1).upper(),
                "channel": 1,
                "signal": -70.0,
                "ssid": HIDDEN_SSID,
                "has_rsn": False,
                "has_wpa": False,
                "has_sae": False,
                "mfp_capable": False,
                "mfp_required": False,
                "has_wps": False,
                "has_tkip": False,
                "has_wep": False,
            }
            continue
        if cur:
            _parse_wifi_ap_line(cur, raw_line.strip())

    if "bssid" in cur:
        aps.append(_finalize_wifi_ap(cur))
    return aps


def _parse_sniff_rssi(sig: str) -> float:
    if not sig:
        return -68.0
    try:
        return float(sig.split(",")[0])
    except ValueError:
        return -68.0


def _handle_probe_frame(subtype: str, sa: str, bssid: str, ssid: str, rssi: float, active_ch: int, state: dict) -> bool:
    if subtype in ("0x0004", "0x04", "4") and _MAC_RE.fullmatch(sa):
        prev_ssid = state["probe_clients"].get(sa, {}).get("ssid", "")
        fallback = prev_ssid if prev_ssid and prev_ssid != "<Broadcast Probe>" else "<Broadcast Probe>"
        state["probe_clients"][sa] = {"mac": sa, "ssid": ssid or fallback, "rssi": rssi, "channel": active_ch}
        return True
    if subtype in ("0x0005", "0x05", "5") and ssid and _MAC_RE.fullmatch(bssid):
        state["uncloaked_ssids"].setdefault(bssid, ssid)
        state["probe_resp_by_bssid"].setdefault(bssid, set()).add(ssid)
        return True
    return False


def _handle_sniff_mgmt(subtype: str, sa: str, da: str, bssid: str, ssid: str, rssi: float, active_ch: int, cat_code: str, act_code: str, state: dict) -> bool:
    if subtype in ("0x000c", "0x0c", "0x000a", "0x0a", "12", "10"):
        state["deauth_count"] += 1
        key = bssid or sa or "UNKNOWN"
        state["deauth_targets"][key] = {"bssid": bssid or sa, "target_client": da or "FF:FF:FF:FF:FF:FF", "rssi": rssi}
        return True
    if subtype in ("0x000b", "0x0b", "0x0000", "0x00", "0x0002", "0x02", "11", "0", "2"):
        state["auth_assoc_count"] += 1
        return True
    if subtype in ("0x000d", "0x0d", "13") and cat_code == "0" and act_code == "4":
        state["csa_count"] += 1
        return True
    if subtype in ("0x0008", "0x08", "8") and ssid:
        state["beacon_ssids"].add(ssid)
        return True
    return _handle_probe_frame(subtype, sa, bssid, ssid, rssi, active_ch, state)


def _process_sniff_line(line: str, active_ch: int, state: dict) -> None:
    parts = line.split("\t")
    if len(parts) < 6:
        return
    subtype, sa, da, bssid, raw_ssid, sig = [p.strip() for p in parts[:6]]
    eapol_type = parts[6].strip() if len(parts) > 6 else ""
    fc_type = parts[7].strip() if len(parts) > 7 else ""
    fc_ds = parts[8].strip() if len(parts) > 8 else ""
    cat_code = parts[9].strip() if len(parts) > 9 else ""
    act_code = parts[10].strip() if len(parts) > 10 else ""
    sa, da, bssid = sa.upper(), da.upper(), bssid.upper()
    ssid = sanitize_label(raw_ssid, 64)
    rssi = _parse_sniff_rssi(sig)

    if eapol_type:
        state["eapol_count"] += 1
    if _handle_sniff_mgmt(subtype, sa, da, bssid, ssid, rssi, active_ch, cat_code, act_code, state):
        return
    if fc_type == "2" and _MAC_RE.fullmatch(bssid):
        if fc_ds in ("0x01", "1") and _MAC_RE.fullmatch(sa) and sa != bssid:
            state["associations"][sa] = bssid
        elif fc_ds in ("0x02", "2") and _MAC_RE.fullmatch(da) and da != bssid and da != "FF:FF:FF:FF:FF:FF":
            state["associations"][da] = bssid


def hop_and_sniff_monitor(mon_iface: str) -> dict:
    """
    Hop monitor interface to next 2.4/5 GHz channel and sniff 1s of 802.11 frames:
    - Deauth/Disassoc count
    - Client Probe Requests (0x04)
    - Hidden SSID Probe Responses (0x05)
    - Client <-> BSSID Data/EAPOL associations
    """
    global _hop_index
    state: dict = {
        "deauth_count": 0,
        "auth_assoc_count": 0,
        "csa_count": 0,
        "eapol_count": 0,
        "beacon_ssids": set(),
        "probe_resp_by_bssid": {},
        "deauth_targets": {},
        "probe_clients": {},
        "uncloaked_ssids": {},
        "associations": {},
    }
    if not _valid_iface(mon_iface):
        return {
            "channel": 6,
            "deauth_count": 0,
            "deauth_targets": [],
            "auth_assoc_count": 0,
            "csa_count": 0,
            "eapol_count": 0,
            "beacon_ssid_count": 0,
            "karma_bssids": [],
            "probe_clients": [],
            "uncloaked_ssids": {},
            "associations": {},
        }

    with _hop_lock:
        active_ch = CHANNEL_HOP_LIST[_hop_index % len(CHANNEL_HOP_LIST)]
        _hop_index += 1
        hop_proc = _run_cmd(["sudo", "-n", "iw", "dev", mon_iface, "set", "channel", str(active_ch)], timeout=5)
        if hop_proc.returncode != 0:
            active_ch = 0

        proc = _run_cmd(
            [
                "tshark", "-n", "-i", mon_iface, "-a", "duration:1", "-T", "fields",
                "-e", "wlan.fc.type_subtype", "-e", "wlan.sa", "-e", "wlan.da",
                "-e", "wlan.bssid", "-e", "wlan.ssid", "-e", "wlan_radio.signal_dbm",
                "-e", "eapol.type", "-e", "wlan.fc.type", "-e", "wlan.fc.ds",
                "-e", "wlan.fixed.category_code", "-e", "wlan.fixed.action_code",
            ],
            timeout=5,
        )

    for line in proc.stdout.splitlines():
        _process_sniff_line(line, active_ch, state)

    karma_bssids = [
        {"bssid": b, "ssids": sorted(ssids)}
        for b, ssids in state["probe_resp_by_bssid"].items()
        if len(ssids) >= 3
    ]

    return {
        "channel": active_ch,
        "deauth_count": state["deauth_count"],
        "deauth_targets": list(state["deauth_targets"].values()),
        "auth_assoc_count": state["auth_assoc_count"],
        "csa_count": state["csa_count"],
        "eapol_count": state["eapol_count"],
        "beacon_ssid_count": len(state["beacon_ssids"]),
        "karma_bssids": karma_bssids,
        "probe_clients": list(state["probe_clients"].values()),
        "uncloaked_ssids": state["uncloaked_ssids"],
        "associations": state["associations"],
    }
