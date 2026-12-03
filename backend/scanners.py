import os
import re
import subprocess
from typing import Dict, List

from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

BT_INTERFACE = os.getenv("BT_INTERFACE", "auto")
WIFI_INTERFACE = os.getenv("WIFI_INTERFACE", "auto")
WIFI_MON_INTERFACE = os.getenv("WIFI_MON_INTERFACE", "auto")
CHANNEL_HOP_LIST = [
    int(c.strip())
    for c in os.getenv("CHANNEL_HOP_LIST", "1,6,11,36,44,149,157").split(",")
    if c.strip().isdigit()
]

_hop_index = 0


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
        return "Smartphone" if minor in (3, 4) else "Mobile Phone"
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
    if BT_INTERFACE and BT_INTERFACE != "auto":
        return BT_INTERFACE
    out = subprocess.getoutput("hciconfig 2>/dev/null")
    found = re.findall(r"^(hci\d+):", out, re.MULTILINE)
    return found[0] if found else "hci0"


def detect_wifi_interfaces() -> tuple[str, str]:
    if WIFI_INTERFACE and WIFI_INTERFACE != "auto":
        wifi_iface = WIFI_INTERFACE
    else:
        out = subprocess.getoutput("iw dev 2>/dev/null")
        ifaces = [m for m in re.findall(r"Interface\s+(\S+)", out) if not m.endswith("mon")]
        external = [i for i in ifaces if i != "wlan0"]
        wifi_iface = external[0] if external else (ifaces[0] if ifaces else "wlan1")

    if WIFI_MON_INTERFACE and WIFI_MON_INTERFACE != "auto":
        mon_iface = WIFI_MON_INTERFACE
    else:
        mon_iface = f"{wifi_iface}mon"
    return wifi_iface, mon_iface


def ensure_hardware_alive() -> dict:
    bt_iface = detect_bt_interface()
    wifi_iface, mon_iface = detect_wifi_interfaces()

    bt_out = subprocess.getoutput(f"hciconfig {bt_iface} 2>/dev/null")
    if "UP RUNNING" not in bt_out:
        subprocess.run(["sudo", "-n", "hciconfig", bt_iface, "up"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        bt_ok = "UP RUNNING" in subprocess.getoutput(f"hciconfig {bt_iface} 2>/dev/null")
    else:
        bt_ok = True

    wifi_out = subprocess.getoutput(f"iw dev {wifi_iface} info 2>/dev/null")
    wifi_ok = "Interface" in wifi_out
    if wifi_ok:
        subprocess.run(["sudo", "-n", "ip", "link", "set", wifi_iface, "up"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if wifi_iface != "wlan0":
            subprocess.run(["sudo", "-n", "nmcli", "device", "set", wifi_iface, "managed", "no"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    mon_out = subprocess.getoutput(f"iw dev {mon_iface} info 2>/dev/null")
    mon_ok = "Interface" in mon_out
    if wifi_ok and not mon_ok:
        subprocess.run(
            ["sudo", "-n", "iw", "dev", wifi_iface, "interface", "add", mon_iface, "type", "monitor"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(["sudo", "-n", "ip", "link", "set", mon_iface, "up"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        mon_ok = "Interface" in subprocess.getoutput(f"iw dev {mon_iface} info 2>/dev/null")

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
    out = subprocess.getoutput(f"hciconfig {bt_iface} 2>/dev/null")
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


def scan_bluetooth_raw(bt_iface: str) -> List[dict]:
    """Scan Bluetooth Classic + BLE via btmgmt find (with real RSSI), falling back to hcitool inq."""
    devices: Dict[str, dict] = {}

    btmgmt_out = subprocess.getoutput(f"sudo -n btmgmt --index {bt_iface} find 2>/dev/null")
    cur_mac = None
    for line in btmgmt_out.splitlines():
        line = line.strip()
        m_found = re.search(r"dev_found:\s+([0-9A-Fa-f:]{17})\s+type\s+(\S+).*rssi\s+(-?\d+)", line)
        if m_found:
            cur_mac = m_found.group(1).upper()
            dev_type = m_found.group(2)
            rssi = float(m_found.group(3))
            devices[cur_mac] = {"mac": cur_mac, "name": f"BT ({dev_type})", "rssi": rssi, "security": dev_type}
        elif cur_mac and line.startswith("name "):
            devices[cur_mac]["name"] = line.split("name ", 1)[1].strip() or devices[cur_mac]["name"]

    if not devices:
        output = subprocess.getoutput(f"hcitool -i {bt_iface} inq --flush 2>/dev/null")
        for line in output.splitlines()[1:]:
            parts = line.strip().split()
            if len(parts) >= 1 and ":" in parts[0]:
                mac = parts[0].upper()
                cod = parts[2] if len(parts) > 2 else "0x000000"
                rssi = -60.0
                rssi_out = subprocess.getoutput(f"hcitool -i {bt_iface} rssi {mac} 2>/dev/null")
                m_rssi = re.search(r"RSSI return value:\s*(-?\d+)", rssi_out)
                if m_rssi:
                    rssi = float(m_rssi.group(1))
                devices[mac] = {
                    "mac": mac,
                    "name": decode_bt_cod(cod),
                    "rssi": rssi,
                    "security": "Bluetooth Classic",
                }

    return list(devices.values())


def _freq_to_channel(freq_mhz: int) -> int:
    if 2412 <= freq_mhz <= 2484:
        return 14 if freq_mhz == 2484 else (freq_mhz - 2407) // 5
    if 5180 <= freq_mhz <= 5885:
        return (freq_mhz - 5000) // 5
    return 1


def scan_wifi_raw(interface: str) -> List[dict]:
    """Scan 2.4 GHz & 5 GHz Wi-Fi APs and parse RSN/WPA/WPA3/802.11w PMF, WPS, and legacy ciphers."""
    output = subprocess.getoutput(
        f"sudo -n iw dev {interface} scan 2>/dev/null | grep -E 'BSS |freq:|SSID:|signal:|primary channel:|RSN:|WPA:|Authentication suites:|Capabilities:|Group cipher:|Pairwise ciphers:|WPS:|WEP'"
    )
    aps: List[dict] = []
    cur: dict = {}

    def finalize_ap(ap: dict) -> dict:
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

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if line.startswith("BSS "):
            if "bssid" in cur:
                aps.append(finalize_ap(cur))
            cur = {
                "bssid": line.split()[1].split("(")[0].upper(),
                "channel": 1,
                "signal": -70.0,
                "ssid": "<Hidden>",
                "has_rsn": False,
                "has_wpa": False,
                "has_sae": False,
                "mfp_capable": False,
                "mfp_required": False,
                "has_wps": False,
                "has_tkip": False,
                "has_wep": False,
            }
        elif line.startswith("freq:") and cur:
            try:
                cur["channel"] = _freq_to_channel(int(float(line.split(":")[1].strip())))
            except ValueError:
                pass
        elif line.startswith("signal:") and cur:
            try:
                cur["signal"] = float(line.split(":")[1].replace("dBm", "").strip())
            except ValueError:
                pass
        elif line.startswith("primary channel:") and cur:
            try:
                cur["channel"] = int(line.split(":")[1].strip())
            except ValueError:
                pass
        elif line.startswith("SSID:") and cur:
            cur["ssid"] = line.split(":", 1)[1].strip() or "<Hidden>"
        elif line.startswith("RSN:") and cur:
            cur["has_rsn"] = True
        elif line.startswith("WPA:") and cur:
            cur["has_wpa"] = True
        elif "SAE" in line and cur:
            cur["has_sae"] = True
        elif "MFP-required" in line and cur:
            cur["mfp_required"] = True
        elif "MFP-capable" in line and cur:
            cur["mfp_capable"] = True
        elif line.startswith("WPS:") and cur:
            cur["has_wps"] = True
        elif "TKIP" in line and cur:
            cur["has_tkip"] = True
        elif "WEP" in line and cur:
            cur["has_wep"] = True

    if "bssid" in cur:
        aps.append(finalize_ap(cur))
    return aps


def hop_and_sniff_monitor(mon_iface: str) -> dict:
    """
    Hop monitor interface to next 2.4/5 GHz channel and sniff 1s of 802.11 frames:
    - Deauth/Disassoc count
    - Client Probe Requests (0x04)
    - Hidden SSID Probe Responses (0x05)
    - Client <-> BSSID Data/EAPOL associations
    """
    global _hop_index
    active_ch = 6
    if CHANNEL_HOP_LIST:
        active_ch = CHANNEL_HOP_LIST[_hop_index % len(CHANNEL_HOP_LIST)]
        _hop_index += 1
        subprocess.run(
            ["sudo", "-n", "iw", "dev", mon_iface, "set", "channel", str(active_ch)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    proc = subprocess.run(
        [
            "tshark",
            "-i",
            mon_iface,
            "-a",
            "duration:1",
            "-T",
            "fields",
            "-e",
            "wlan.fc.type_subtype",
            "-e",
            "wlan.sa",
            "-e",
            "wlan.da",
            "-e",
            "wlan.bssid",
            "-e",
            "wlan.ssid",
            "-e",
            "wlan_radio.signal_dbm",
            "-e",
            "eapol.type",
        ],
        capture_output=True,
        text=True,
    )

    deauth_count = 0
    auth_assoc_count = 0
    csa_count = 0
    eapol_count = 0
    beacon_ssids: set[str] = set()
    probe_resp_by_bssid: Dict[str, set[str]] = {}
    deauth_targets: Dict[str, dict] = {}
    probe_clients: Dict[str, dict] = {}
    uncloaked_ssids: Dict[str, str] = {}
    associations: Dict[str, str] = {}

    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 6:
            continue
        subtype, sa, da, bssid, ssid, sig = [p.strip() for p in parts[:6]]
        eapol_type = parts[6].strip() if len(parts) > 6 else ""
        sa = sa.upper()
        da = da.upper()
        bssid = bssid.upper()
        try:
            rssi = float(sig) if sig else -68.0
        except ValueError:
            rssi = -68.0

        if eapol_type:
            eapol_count += 1

        if subtype in ("0x000c", "0x0c", "0x000a", "0x0a", "12", "10"):
            deauth_count += 1
            key = bssid or sa or "UNKNOWN"
            deauth_targets[key] = {
                "bssid": bssid or sa,
                "target_client": da or "FF:FF:FF:FF:FF:FF",
                "rssi": rssi,
            }
        elif subtype in ("0x000b", "0x0b", "0x0000", "0x00", "0x0002", "0x02", "11", "0", "2"):
            auth_assoc_count += 1
        elif subtype in ("0x000d", "0x0d", "13"):
            csa_count += 1
        elif subtype in ("0x0008", "0x08", "8") and ssid:
            beacon_ssids.add(ssid)
        elif subtype in ("0x0004", "0x04", "4") and re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", sa):
            probe_clients[sa] = {"mac": sa, "ssid": ssid or "<Broadcast Probe>", "rssi": rssi, "channel": active_ch}
        elif subtype in ("0x0005", "0x05", "5") and ssid and re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", bssid):
            uncloaked_ssids[bssid] = ssid
            probe_resp_by_bssid.setdefault(bssid, set()).add(ssid)
        elif bssid and sa and sa != bssid and re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", sa) and re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", bssid):
            associations[sa] = bssid

    karma_bssids = [
        {"bssid": b, "ssids": sorted(ssids)}
        for b, ssids in probe_resp_by_bssid.items()
        if len(ssids) >= 3
    ]

    return {
        "channel": active_ch,
        "deauth_count": deauth_count,
        "deauth_targets": list(deauth_targets.values()),
        "auth_assoc_count": auth_assoc_count,
        "csa_count": csa_count,
        "eapol_count": eapol_count,
        "beacon_ssid_count": len(beacon_ssids),
        "karma_bssids": karma_bssids,
        "probe_clients": list(probe_clients.values()),
        "uncloaked_ssids": uncloaked_ssids,
        "associations": associations,
    }
