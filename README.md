# WIRELESS-X AI

**Wireless Threat Detection, Proximity Radar, AI Security Review & Forensic Audit Console**

WIRELESS-X AI is a defensive Wireless Security Operations Center (WSOC) for dual-radio **Wi-Fi (2.4 & 5 GHz)** and **Bluetooth Classic** monitoring, adaptive machine-learning anomaly scoring, authorized device posture auditing, and tamper-evident forensic logging.

---

## Key Capabilities

- **Dual-Radio Auto-Discovery & Live Telemetry:** Auto-detects Bluetooth (`btmgmt find` / `hcitool`) and external USB Wi-Fi (`iw scan` + auto-created `*mon` virtual monitor interface via `tshark`), streaming live state over WebSockets (`/ws/telemetry`).
- **Adaptive ML & Graph Detection:**
  - **PyOD `ECOD`** trained on live RF telemetry (`>= 16` real samples, zero synthetic baseline)
  - **`DBSCAN`** clustering of IEEE locally-administered randomized MACs
  - **`NetworkX`** mesh-safe Evil Twin / security-downgrade correlation (`WPA3` / `PMF` / `WPS` / `TKIP` / `WEP`)
  - **802.11 Monitor Detections:** Deauth/Disassoc floods (with target BSSID, client, and RSSI distance), Auth/Assoc floods, Beacon floods, KARMA probe-response baiting, CSA abuse, abnormal EAPOL bursts, hidden SSID uncloaking, and client probe tracking
  - **Bluetooth Classic Checks:** Host discoverability (`PISCAN`) audit, `CoD` device-type decoding, `bluetoothctl block` enforcement, and `OBEX` / `RFCOMM` / `HID` SDP risk flagging
- **2.4 & 5 GHz Spectrum & Proximity Radar:** Live Recharts v3 channel activity chart and 2-meter perimeter radar with RSSI `Approaching` / `Moving Away` trend tracking.
- **Security Assistant & AI Security Review (LangGraph + Gemini):** Stateful `red_ai → blue_ai → purple_ai` pipeline powered by `google-genai` (`gemini-3.1-flash-lite`).
- **Forensic Hash-Chained Ledger & Wireshark Bridge:** SQLite WAL-mode database with SHA-256 hash-chained alerts (covering timestamp, priority, severity, MITRE ID, source, title, detail), one-click integrity verification (`/api/ledger/verify`), live `.pcap` and `.btsnoop` captures, CSV export, and PDF audit reports.

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React 19, TypeScript, Vite 8, Recharts 3, Lucide Icons |
| **Backend** | Python 3.14, FastAPI, Uvicorn, Pydantic v2, `aiosqlite`, `python-dotenv` |
| **AI & ML** | LangGraph, `google-genai` (`gemini-3.1-flash-lite`), `pyod` (`ECOD`), `scikit-learn` (`DBSCAN`), `networkx` |
| **RF & Capture** | BlueZ (`hciconfig`, `btmgmt`, `hcitool`, `btmon`, `bluetoothctl`, `sdptool`, `l2ping`), `iw`, `tshark` / `dumpcap`, `nmcli` |
| **Forensics** | SQLite (WAL mode + SHA-256 chain), `mac-vendor-lookup`, ReportLab |

---

## Project Structure

```text
Wireless-X AI/
├── .gitignore
├── README.md
├── start.sh                       # One-command backend + frontend launcher
├── backend/
│   ├── .env.example               # Backend environment template
│   ├── ai_agents.py               # LangGraph Red -> Blue -> Purple AI workflow
│   ├── ledger.py                  # Async SQLite WAL + SHA-256 ledger & CSV export
│   ├── main.py                    # FastAPI REST & WebSocket server
│   ├── ml_engine.py               # PyOD ECOD, DBSCAN, RSSI trend, NetworkX graph
│   ├── requirements.txt           # Python dependencies
│   ├── scanners.py                # Dual-radio auto-discovery, iw/btmgmt/tshark scanners
│   └── setup_sudoers.sh           # dumpcap capabilities + scoped sudoers setup
├── deploy/
│   ├── docker-compose.yml
│   └── wireless-x-backend.service
└── frontend/
    ├── .env.example               # Frontend environment template
    ├── index.html
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts
    └── src/
        ├── App.tsx                # Dashboard, radar, Security Assistant & Testing drawers
        ├── index.css              # Responsive grid & mobile layout styles
        ├── main.tsx
        └── vite-env.d.ts
```

---

## Environment Configuration

Copy the templates and configure your `.env` files (never commit `.env`):

```bash
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env
```

- **Backend (`backend/.env`):** `GEMINI_API_KEY`, `GEMINI_MODEL`, `BACKEND_HOST`, `BACKEND_PORT`, `CORS_ORIGINS`, `API_TOKEN`, `DB_PATH`, `REPORT_PDF_FILENAME`, `PCAP_CAPTURE_FILENAME`, `BTSNOOP_CAPTURE_FILENAME`, `PCAP_CAPTURE_DURATION_SEC`, `ALERT_COOLDOWN_SEC`, `SCAN_INTERVAL_SEC`, `BT_INTERFACE`, `WIFI_INTERFACE`, `WIFI_MON_INTERFACE`, `CHANNEL_HOP_LIST`, `RSSI_TX_POWER_WIFI`, `RSSI_TX_POWER_BT`, `BASELINE_ALLOWLIST_PATH`, `MAX_LOG_RETENTION`, `WEBHOOK_URL`.
- **Frontend (`frontend/.env`):** `VITE_API_BASE_URL`, `VITE_WS_URL`, `VITE_API_TOKEN`.

---

## Quick Start (Kali Linux / Linux)

```bash
# 1. Install system tools
sudo apt update && sudo apt install -y \
  bluez bluez-tools wireless-tools iw tshark wireshark-common network-manager

# 2. Setup backend venv & offline IEEE OUI DB
cd "Wireless-X AI/backend"
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade -r requirements.txt
.venv/bin/python -c "from mac_vendor_lookup import MacLookup; MacLookup().update_vendors()"

# 3. Grant dumpcap packet-capture capabilities & scoped sudo (one-time)
bash setup_sudoers.sh

# 4. Install frontend dependencies
cd ../frontend && npm install && cd ..

# 5. Launch both servers
./start.sh
```

Open **<http://localhost:5173>** for the dashboard and **<http://localhost:8000/docs>** for the FastAPI Swagger UI.

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `WS` | `/ws/telemetry` | Live device inventory, spectrum, alerts & hardware status (first-message auth or `Authorization: Bearer` if `API_TOKEN` set) |
| `POST` | `/api/devices/{mac}/trust` | Set device status (`TRUSTED`, `BLOCKED`, `UNKNOWN`) + `bluetoothctl` enforcement |
| `GET/POST` | `/api/allowlist` | Read or update authorized baseline MAC allowlist |
| `GET` | `/api/ledger/verify` | Verify SHA-256 hash-chain integrity across all alerts |
| `POST` | `/api/alerts/{id}/ack` | Acknowledge an alert |
| `POST` | `/api/copilot` | Query Gemini Security Assistant |
| `POST` | `/api/ai/purple-cycle` | Run LangGraph `Red → Blue → Purple` security review |
| `POST` | `/api/purpleteam/execute` | Run authorized validation (`PMF_RESILIENCE`, `HANDSHAKE_AUDIT`, `BT_SDP_SURFACE`, `BT_L2CAP_AUDIT`) |
| `GET` | `/api/capture/pcap` | Capture live 802.11 frames and download `.pcap` |
| `GET` | `/api/capture/btsnoop` | Capture live Bluetooth HCI frames and download `.btsnoop` |
| `GET` | `/api/export/devices.csv` | Export device inventory as CSV |
| `GET` | `/api/report/pdf` | Generate and download SHA-256 hash-chained PDF report |

---

## Ethical & Legal Disclaimer

This software is intended strictly for **defensive wireless monitoring, academic research, and authorized security auditing on hardware and networks you own or have explicit permission to test**.
