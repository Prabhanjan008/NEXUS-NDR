# NEXUS-NDR — AI-Based Network Anomaly Detection & Response

An AI-powered local **Network Detection & Response (NDR)** dashboard for Windows laptops and home/hotspot Wi-Fi networks. NEXUS-NDR combines real-time OS & packet monitoring, offline hybrid Machine Learning, and 1-click active defense in a clean web interface.

---

## Screenshots

### Welcome Screen
![NEXUS-NDR Welcome Screen](docs/screenshots/welcome.png)

### Overview Dashboard (Live AI Guard Gauge, Connections Graph, Apps & Wi-Fi)
![NEXUS-NDR Overview Dashboard](docs/screenshots/overview.png)

### Live Apps & Deep Packet Scan
![NEXUS-NDR Live Apps & Scan](docs/screenshots/live_apps.png)

### Home Wi-Fi Device & Intruder Scanner
![NEXUS-NDR Wi-Fi Devices](docs/screenshots/wifi_devices.png)

### Real-Time Security Alerts & 1-Click Blocking
![NEXUS-NDR Alerts](docs/screenshots/alerts.png)

---

## Key Features

1. **Overview Dashboard (100% Live Data)**
   - Live counters for active apps, open TCP connections, connected Wi-Fi devices (with your laptop IP), and open alerts.
   - **AI Guard Status Gauge (0–100 Safety Score)** driven by real-time normal vs. suspicious flows.
   - **Interactive Live Connections Graph** updating every 5 seconds with hover tooltips.
   - Live **Apps**, **Wi-Fi Devices**, and **Latest AI Verdicts** with exact names, IPs, and local timestamps.

2. **Live Apps & Deep Packet Scan**
   - GlassWire-style view of every running app and background Windows service using the internet (`netstat` + `tasklist`), with `.exe` names, remote IP addresses, and start times.
   - Optional **Deep AI Packet Stream** powered by **Scapy** to capture and score live packets in real time.

3. **Wi-Fi Device & Intruder Scanner**
   - Discovers every router, laptop, and phone on your Wi-Fi or mobile hotspot via ARP table + fast parallel subnet probing.
   - Resolves hostnames and hardware vendors (including randomized **Private MAC** detection for modern iOS/Android devices) and tracks first-seen timestamps.
   - 1-click **My Device (Trust)** or **Block** actions.

4. **Real-Time Alerts, Auto Threat Pop-up & Active Defense**
   - Automatic **Live Threat Pop-up** whenever a new threat is detected, showing **What happened**, **Why the AI flagged it**, **How it happened**, and **Recommended next steps**.
   - Grouped incident cards with exact timestamps, **Why?** AI breakdown, **Mark Safe (Trust)**, **Resolve**, and **1-Click Block IP** via Windows Defender Firewall (`netsh advfirewall`).

---

## Hybrid Offline AI Architecture

All ML runs **100% offline** on the local machine (no cloud LLM or external API keys required):

- **Model 1 — Isolation Forest (Unsupervised):** Learns normal baseline traffic and scores every flow for anomalies to catch unknown / zero-day behavior.
- **Model 2 — Random Forest Classifier (Supervised):** Classifies anomalous flows into **9 MITRE ATT&CK categories** (Port Scan, DDoS, Brute Force, etc.) in `<1ms` per flow, producing risk scores, confidence, feature attributions, and remediation steps.
- **Zero-Day Fallback:** Unusual flows that do not match a known attack class are labeled `ZERO_DAY_ANOMALY`.

> *Note:* The supervised classifier was benchmarked on a generated 9-class dataset. Real-world enterprise deployment would train on larger public intrusion datasets (e.g., CICIDS2017 / UNSW-NB15) with multi-flow sliding-window features.

---

## Tech Stack

- **Frontend:** React, TypeScript, Vite, Tailwind CSS, `motion/react`, `lucide-react`
- **Backend:** FastAPI (Python 3.11), SQLAlchemy, SQLite (WAL mode)
- **Network & Security:** Scapy, Windows `netstat`, `tasklist`, `arp`, `netsh wlan`, `netsh advfirewall`
- **Machine Learning:** `scikit-learn`, `pandas`, `joblib`

---

## Quick Start (Windows)

### 1. One-Click Launch
Double-click **`start_nexus.bat`** in the project root (run **As Administrator** if you want Windows Firewall `netsh` blocking enabled), then open:
- **Frontend:** `http://localhost:5173`
- **Backend API:** `http://127.0.0.1:8000`

### 2. Manual Setup
```powershell
# Backend
cd backend
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
$env:PYTHONPATH = "."
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# Frontend (in a second terminal)
cd frontend
npm install
npm run dev
```

---

## Safety & Ethics Notice

NEXUS-NDR is built for **authorized local monitoring and educational security testing** on networks and devices you own. Never run port scans or attack simulations against networks or devices without explicit permission.
