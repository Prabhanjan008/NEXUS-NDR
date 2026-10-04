# NEXUS-NDR
### AI-Based Network Anomaly Detection & Response

NEXUS-NDR is a production-grade Network Detection and Response (NDR) platform designed for modern Security Operations Centers (SOC). The system learns normal network behavior from historical network traffic flows, detects behavioral deviations using unsupervised machine learning, calculates multi-factor risk scores, and equips security analysts with an investigation and alert triage console.

---

## Current Development Status

```text
================================================================================
STATUS: PHASES 1 THROUGH 10 COMPLETE (100% OPERATIONAL & VERIFIED)
PIPELINE: REAL-TIME CONTINUOUS LIVE CAPTURE -> 5-TUPLE AGGREGATION -> ML SCORING
MODEL: ISOLATION FOREST (iso_forest_v1) | CALIBRATION: calibration_v1 (P97 = 0.6176)
TEST SUITE: 79 TESTS PASSING (100%)
================================================================================
```

| Phase | Description | Status |
| :--- | :--- | :--- |
| **Phase 1** | Project Architecture, Database Models, FastAPI Scaffolding, React Frontend Foundation | **COMPLETE** |
| **Phase 2** | Network Data Ingestion, Cleaning, Normalization, Feature Engineering, Device Discovery | **COMPLETE** |
| **Phase 3** | LIVE / TEST Database Separation & Synthetic Traffic Ingestion Quarantine | **COMPLETE** |
| **Phase 4** | Real Physical Packet Capture via Scapy & Npcap on Authorized Interfaces | **COMPLETE** |
| **Phase 5** | 5-Tuple Network Flow Aggregation Engine (`source_type = 'LIVE'`) | **COMPLETE** |
| **Phase 6** | Continuous Autonomous Live Network Flow Monitoring & Background Ingestion | **COMPLETE** |
| **Phase 7** | Real LIVE ML Feature Extraction Pipeline (Canonical 9 Features, RobustScaler) | **COMPLETE** |
| **Phase 8** | Real Isolation Forest Anomaly Model Training & Model Versioning (`iso_forest_v1`) | **COMPLETE** |
| **Phase 9** | Baseline Behavior Profiling & Anomaly Threshold Calibration (`calibration_v1`, Cutoff: 0.6176) | **COMPLETE** |
| **Phase 10**| Real-Time Live Anomaly Detection Engine (Online Flow Scoring, API & Live Verification) | **COMPLETE** |

---

## Architecture Pipeline

```
                                  +------------------------------+
                                  |     Network Data Source      |
                                  | (CSV / CIC-IDS2017 / Live)   |
                                  +--------------+---------------+
                                                 |
                                                 v
                                  +------------------------------+
                                  |     Dataset Loader & Safe    |
                                  |    Path Validation Layer     |
                                  +--------------+---------------+
                                                 |
                                                 v
                                  +------------------------------+
                                  |    Column Mapping Layer      |
                                  | (Standard / CIC-IDS / Zeek)  |
                                  +--------------+---------------+
                                                 |
                                                 v
                                  +------------------------------+
                                  |   Data Cleaning & Audit      |
                                  | (Drop NaNs, Infs, Dups, IPs) |
                                  +--------------+---------------+
                                                 |
                                                 v
                                  +------------------------------+
                                  |   Normalization & UTC ISO    |
                                  +--------------+---------------+
                                                 |
                                                 v
                                  +------------------------------+
                                  |    Feature Extraction &      |
                                  |  RFC 1918 Scope Classifier   |
                                  +--------------+---------------+
                                                 |
                                                 v
                                  +------------------------------+
                                  |   Device Inventory Mapper    |
                                  +--------------+---------------+
                                                 |
                                                 v
                                  +------------------------------+
                                  |   PostgreSQL / SQLite DB     |
                                  | (network_events & devices)   |
                                  +--------------+---------------+
                                                 |
                                                 v
                                  +------------------------------+
                                  |     FastAPI REST Engine      |
                                  |    (Endpoints & Telemetry)   |
                                  +--------------+---------------+
                                                 |
                                                 v
                                  +------------------------------+
                                  |     React + TS SOC UI &      |
                                  |    Interactive Terminal      |
                                  +------------------------------+
```

---

## Detailed Breakdown: What Has Been Built

### 1. Phase 1 — Foundation & Architecture
- **FastAPI Core**: Modular backend setup with environment-driven settings (`pydantic-settings`), CORS security middleware, and a database health probe (`/health`).
- **Database Architecture (SQLAlchemy 2.0)**:
  - `Device`: Monitored network devices, IP, MAC, hostname, event counts, bytes sent, unique destinations.
  - `NetworkEvent`: Raw and engineered network flow records with flow metrics and scopes.
  - `AnomalyScore`: Schema prepared for Phase 3 ML anomaly probability outputs ($0.0 - 1.0$).
  - `Alert`: Multi-severity SOC alert records (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
  - `ModelConfig`: Configurable sensitivity thresholds and feature weights.
- **Frontend Scaffolding**: React 18, TypeScript, Vite, Tailwind CSS, Lucide icons, and Recharts.
- **Strict Black + White Terminal Aesthetic**: `#09090B` background, hairline zinc borders, monospace typography, and subtle security signal indicators.

---

### 2. Phase 2 — Network Data Ingestion & Feature Engineering

#### Modular Pipeline Components (`backend/app/utils/`)
- **`dataset_loader.py`**: Safe dataset loader defending against directory traversal attacks, validating extensions (`.csv`, `.tsv`), detecting empty/corrupt files, and streaming large datasets via chunks (`stream_chunks`).
- **`data_validator.py`**: Column mapping layer mapping heterogeneous dataset formats into canonical fields (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `timestamp`, `duration`, `packets`, `bytes`). Validates IPv4/IPv6 addresses, port ranges ($0-65535$), and protocol normalization (e.g. `6` $\to$ `TCP`, `17` $\to$ `UDP`, `1` $\to$ `ICMP`).
  - Supported profiles: `standard`, `CIC-IDS2017`, `zeek`, and `generic`.
- **`data_normalizer.py`**: Drops duplicate flow records, handles missing and infinite numeric values, standardizes timestamps into UTC ISO-8601 strings, and generates an audit `CleaningReport`.
- **`feature_extractor.py`**: Generates engineered network features:
  - `packets_per_sec`: Safe rate calculation with epsilon floor preventing zero-duration division.
  - `bytes_per_sec`: Bandwidth transmission rate.
  - `bytes_per_packet`: Payload density metric.
  - `traffic_scope`: RFC 1918 classification (`INTERNAL` for `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8` vs `EXTERNAL` for public egress).
  - `port_category`: IANA classification (`WELL_KNOWN`, `REGISTERED`, `DYNAMIC_EPHEMERAL`).
  - Device aggregations: `connection_frequency` and `unique_destinations`.
- **`ingestion_service.py`**: Orchestrates the entire Load $\to$ Validate $\to$ Clean $\to$ Normalize $\to$ Extract Features $\to$ Classify $\to$ Store workflow. Maintains an in-memory `IngestionStatusTracker` reporting live pipeline status.
- **`live_collector.py`**: **Live Physical Network Sniffer**. Inspects active host TCP/UDP sockets (using native system connection tracking), extracts real active flows, and streams them into the database.

#### Backend REST Endpoints (`backend/app/api/endpoints/`)
- `POST /api/traffic/ingest`: Controlled flow dataset ingestion from verified paths.
- `POST /api/traffic/capture-live`: Sniffs active sockets from the host machine and ingests them into the DB.
- `GET /api/traffic/ingestion/status`: Real-time status, row counters, time ranges, and cleaning statistics.
- `GET /api/traffic`: Paginated flow exploration with protocol, scope, and device filters.
- `GET /api/traffic/analytics`: Aggregated telemetry, protocol distribution, and top communicators.
- `GET /api/devices`: Paginated monitored enterprise device inventory.
- `GET /api/devices/{id}`: Detailed profile with recent communication history.
- `GET /api/dashboard/stats`: Database-backed system telemetry and component readiness.

#### Frontend SOC Terminal Dashboard (`frontend/src/App.tsx`)
- **Live System Cards**:
  - `FASTAPI BACKEND` $\to$ `ONLINE`
  - `DATABASE` $\to$ `CONNECTED`
  - `ML ANOMALY ENGINE` $\to$ `STANDBY` *(Awaiting Phase 4)*
  - `TRAFFIC INGESTION` $\to$ `ACTIVE`
- **Dynamic Telemetry Grid**: Real database counts for Devices, Flow Events, Internal Flows, External Flows, Total Bytes, and Total Packets.
- **Tab Navigation**:
  - `[ DASHBOARD ]`: Subsystem readiness, key telemetry metrics, and monitored assets table.
  - `[ TRAFFIC ANALYTICS ]`: Protocol distribution bar charts, RFC 1918 traffic scope ratio meter, and paginated raw flow telemetry table with scope/protocol filtering.
- **Interactive SOC Terminal Console**:
  - `$ nexus capture` $\to$ Sniffs and ingests real host network traffic.
  - `$ nexus status` $\to$ Queries backend, database, and engine health.
  - `$ nexus traffic` $\to$ Prints live flow counts, volume, and top protocols.
  - `$ nexus devices` $\to$ Lists active monitored network assets.
  - `$ nexus ingest` $\to$ Ingests sample flow datasets.
  - `$ help` & `$ clear` $\to$ Command assistance and buffer clearing.

---

## How to Run NEXUS-NDR

### Step 1: Start the Backend (Terminal 1)

```powershell
cd "C:\Users\ADMIN\OneDrive - Chanakya University\Desktop\AI-Based Network Anomaly Detection"
.\backend\venv\Scripts\Activate.ps1
$env:PYTHONPATH="backend"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Backend will be available at:
- **API Root**: [http://127.0.0.1:8000](http://127.0.0.1:8000)
- **Interactive OpenAPI (Swagger) Docs**: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- **Health Check**: [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)

---

### Step 2: Start the Frontend (Terminal 2)

```powershell
cd "C:\Users\ADMIN\OneDrive - Chanakya University\Desktop\AI-Based Network Anomaly Detection\frontend"
npm run dev
```

Open your browser at:
- **SOC Web Dashboard**: **[http://localhost:5173](http://localhost:5173)**

---

### Step 3: Ingest Network Traffic Data

You can ingest data in three ways:

#### A. Ingest Your Actual Host Physical Network Traffic (Real Sockets)
- **In Browser**: Click the green **`[ CAPTURE LIVE TRAFFIC ]`** button in the top banner.
- **In Terminal**: Type `nexus capture` in the browser console.
- **Via PowerShell**:
  ```powershell
  $env:PYTHONPATH="backend"
  .\backend\venv\Scripts\python -m app.services.live_collector
  ```

#### B. Ingest the Sample Dataset via CLI
```powershell
$env:PYTHONPATH="backend"
.\backend\venv\Scripts\python -m app.services.ingestion_service --file data/samples/sample_flows.csv
```

#### C. Ingest via REST API
```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/traffic/ingest" `
  -ContentType "application/json" `
  -Body '{"filepath": "data/samples/sample_flows.csv"}'
```

---

### Step 4: Run the Automated Test Suite

To verify all 27 unit and integration tests:

```powershell
cd "C:\Users\ADMIN\OneDrive - Chanakya University\Desktop\AI-Based Network Anomaly Detection"
$env:PYTHONPATH="backend"
.\backend\venv\Scripts\pytest backend\tests -v
```

**Results (27/27 Passing)**:
- `test_loader.py` (5 tests): File verification, traversal defense, empty file detection, chunk streaming.
- `test_validation.py` (5 tests): IP syntax, port boundaries, protocol mapping, CIC-IDS headers.
- `test_features.py` (4 tests): Traffic scopes, IANA ports, zero-duration safe rates, derived metrics.
- `test_feature_extractor.py` (4 tests): Flow schemas, external detection, feature pipeline.
- `test_ingestion.py` (1 test): End-to-end ingestion pipeline execution and report generation.
- `test_api_traffic.py` (6 tests): Endpoints, pagination, filtering, analytics, device profiles, status.
- `test_health.py` (2 tests): System health probes.

---

## Directory Organization

```text
AI-Based Network Anomaly Detection/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── endpoints/
│   │   │   │   ├── dashboard.py     # Live SOC telemetry endpoint
│   │   │   │   ├── devices.py       # Device inventory & profiles
│   │   │   │   └── traffic.py       # Flow queries, analytics, ingestion
│   │   │   └── router.py            # API routing v1
│   │   ├── core/
│   │   │   ├── config.py            # App settings & CORS
│   │   │   └── database.py          # SQLAlchemy engine & session maker
│   │   ├── models/                  # Device, NetworkEvent, Alert, AnomalyScore
│   │   ├── schemas/                 # Pydantic v2 validation models
│   │   ├── services/
│   │   │   ├── ingestion_service.py # Core Phase 2 pipeline & CLI runner
│   │   │   └── live_collector.py    # Host socket sniffer & real flow collector
│   │   └── utils/
│   │       ├── dataset_loader.py    # Safe loader & chunk streamer
│   │       ├── data_validator.py    # Column mapping & type validation
│   │       ├── data_normalizer.py   # Deduplication & cleaning
│   │       └── feature_extractor.py # Rate features & RFC 1918 classifier
│   └── tests/                       # 27 automated unit & integration tests
├── data/
│   ├── raw/                         # Raw datasets & live_capture.csv
│   ├── processed/                   # Cleaned and normalized datasets
│   └── samples/
│       └── sample_flows.csv         # Small sample dataset for quick testing
├── docs/
│   └── data-pipeline.md             # Technical data pipeline documentation
└── frontend/
    ├── src/
    │   ├── App.tsx                  # SOC Dashboard, Traffic Analytics, Terminal
    │   ├── main.tsx                 # React entry point
    │   └── styles/index.css         # Minimal monochrome design system
    ├── package.json
    └── vite.config.ts
```

---

---

## Phase 4, Phase 5 & Phase 6: Real Live Flow Pipeline

NEXUS-NDR features an end-to-end, production-grade real live flow pipeline capturing raw packets directly from host physical network adapters and converting them into 5-tuple flow records persisted into PostgreSQL/SQLite:

```text
Host Network Interface (e.g. Wi-Fi / Ethernet)
            ↓
Scapy Packet Capture Engine (WinPcap / Npcap NDIS 6)
            ↓
5-Tuple Flow Aggregator (src_ip, dst_ip, sport, dport, proto)
            ↓
Inactivity Timeout Window (2.0s) & TCP FIN/RST Teardown
            ↓
Completed Network Flows (duration, rates, byte & packet counts)
            ↓
Database Persistence (source_type = 'LIVE')
            ↓
FastAPI Telemetry Endpoints & Real-Time SOC Dashboard
```

### Operational Modes

1. **Continuous Live Monitoring (Phase 6)**:
   - Sniffs raw packets continuously on the active network interface.
   - Converts packets into 5-tuple active flows in memory with thread-safe synchronization.
   - Periodic flusher thread automatically commits completed flows to the database every 1.5s upon inactivity timeout (default 2.0s).
   - Graceful shutdown sweeps all remaining active flows, flushes them to the database, and reports runtime statistics:
     - `PACKETS RECEIVED`
     - `ACTIVE FLOWS`
     - `COMPLETED FLOWS`
     - `FLOWS WRITTEN TO DATABASE`
     - `CAPTURE DURATION`
   - Single-instance protection prevents duplicate sniffer sessions.

2. **Finite Live Flow Test Mode (Phase 5)**:
   - Captures a fixed batch of real packets (e.g., 20 packets) and flushes completed flows to the database.

### How to Run Live Ingestion

**Via Unified CLI**:
```powershell
# Continuous live monitoring (runs until Ctrl+C)
.\nexus.bat live-monitor

# Finite test mode (capture 20 packets and persist flows)
.\nexus.bat live-flow --count 20

# Raw Scapy packet capture test
.\nexus.bat packet-capture --count 10

# List detected network interfaces
.\nexus.bat interfaces

# System health and live database record status
.\nexus.bat status
```

**Via SOC Web Dashboard**:
- Click the **`[START LIVE MONITOR]`** button on the top banner. The button transitions to active monitoring mode displaying real-time packet counts.
- Click **`[STOP LIVE MONITOR]`** to halt capture; active flows are gracefully finalized and persisted to the database.
- Alternatively, type `nexus live-monitor start`, `nexus live-monitor stop`, or `nexus live-monitor status` into the interactive SOC terminal.

### Verification SQL Query

```sql
SELECT
    id,
    timestamp,
    source_ip,
    destination_ip,
    source_port,
    destination_port,
    protocol,
    packet_count,
    byte_count,
    duration,
    source_type
FROM network_events
WHERE source_type = 'LIVE'
ORDER BY timestamp DESC
LIMIT 10;
```

---

## Directory Organization

```text
AI-Based Network Anomaly Detection/
├── nexus.bat                        # Windows unified CLI wrapper
├── nexus.py                         # Unified NEXUS CLI implementation
├── verify_live_flows.py             # Database flow verification script
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── endpoints/
│   │   │   │   ├── dashboard.py     # Live SOC telemetry endpoint
│   │   │   │   ├── devices.py       # Device inventory & profiles
│   │   │   │   └── traffic.py       # Flow queries, live-monitor & packet-capture APIs
│   │   │   └── router.py            # API routing v1
│   │   ├── core/
│   │   │   ├── config.py            # App settings & CORS
│   │   │   └── database.py          # SQLAlchemy engine & session maker
│   │   ├── models/                  # Device, NetworkEvent, Alert, AnomalyScore
│   │   ├── schemas/                 # Pydantic v2 validation models
│   │   ├── services/
│   │   │   ├── packet_capture.py    # Scapy raw packet sniffer & interface detection
│   │   │   ├── flow_aggregator.py   # ContinuousLiveMonitor & FlowAggregator
│   │   │   ├── ingestion_service.py # Phase 2 dataset pipeline runner
│   │   │   └── live_collector.py    # Host socket sniffer
│   │   └── utils/
│   │       ├── dataset_loader.py    # Safe loader & chunk streamer
│   │       ├── data_validator.py    # Column mapping & type validation
│   │       ├── data_normalizer.py   # Deduplication & cleaning
│   │       └── feature_extractor.py # Rate features & RFC 1918 classifier
│   └── tests/                       # 39 automated unit & integration tests (100% passing)
├── data/
│   ├── raw/                         # Raw datasets & live_capture.csv
│   ├── processed/                   # Cleaned and normalized datasets
│   └── samples/
│       └── sample_flows.csv         # Isolated test dataset (separated from live production)
├── docs/
│   └── data-pipeline.md             # Technical data pipeline documentation
└── frontend/
    ├── src/
    │   ├── App.tsx                  # SOC Dashboard, Traffic Analytics, Terminal, Live Monitor
    │   ├── main.tsx                 # React entry point
    │   └── styles/index.css         # Minimal monochrome design system
    ├── package.json
    └── vite.config.ts
```

---

---

## Phase 7: Real Live ML Feature Pipeline

NEXUS-NDR features a production-grade machine learning feature extraction and preprocessing pipeline operating strictly on verified LIVE network flow records (`source_type = 'LIVE'`).

All TEST data remains strictly isolated and is never accessed or fitted. A strict 1:1 mapping between ML matrix row indices and original `NetworkEvent` IDs is preserved for subsequent anomaly scoring and alert attribution.

```text
NetworkEvent Database (source_type = 'LIVE')
                  ↓
Strict LIVE Filter & TEST Isolation Audit (0 TEST records used)
                  ↓
Data Cleaning & Range Validation (Packet count >= 1, Byte count >= 0, Duration >= 0, Ports [0, 65535])
                  ↓
Observed Categorical Encoding (Protocol & Traffic Scope)
                  ↓
Canonical 9-Feature Vector Generation
                  ↓
RobustScaler Normalization (Median / IQR outlier-resilient scaling)
                  ↓
Feature Matrix (X_raw, X_scaled) & Event ID Index Mapping
                  ↓
FastAPI ML Endpoints & CLI Telemetry
```

### The Canonical 9-Feature Vector

| # | Feature Name | Source Column | Type | Validation / Value Range | Description |
|---|---|---|---|---|---|
| 1 | `packet_count` | `NetworkEvent.packet_count` | Integer | $\ge 1$ | Cumulative packet count in flow |
| 2 | `byte_count` | `NetworkEvent.byte_count` | BigInteger | $\ge 0$ | Cumulative byte payload volume |
| 3 | `duration` | `NetworkEvent.duration` | Float | $\ge 0.001\text{s}$ | Active flow duration in seconds |
| 4 | `packets_per_sec` | `NetworkEvent.packets_per_sec` | Float | $\ge 0.0$, finite | Volumetric packet rate |
| 5 | `bytes_per_sec` | `NetworkEvent.bytes_per_sec` | Float | $\ge 0.0$, finite | Volumetric byte throughput |
| 6 | `source_port` | `NetworkEvent.source_port` | Integer | $0 \dots 65535$ | Origin transport port (0 for ICMP/IGMP) |
| 7 | `destination_port` | `NetworkEvent.destination_port` | Integer | $0 \dots 65535$ | Target service port (0 for ICMP/IGMP) |
| 8 | `protocol_encoded` | `NetworkEvent.protocol` | Integer | $0 \dots K-1$ | Deterministic observed protocol code |
| 9 | `traffic_scope_encoded`| `NetworkEvent.traffic_scope` | Integer | $0 \dots 1$ | RFC-1918 perimeter boundary code |

### Categorical Encodings (Derived from Real Observed Values)

- **Protocol Encoding**:
  - `0: IGMP` (Internet Group Management Protocol - multicast control)
  - `1: IPV6-0` (IPv6 Hop-by-Hop Option header)
  - `2: TCP` (Transmission Control Protocol - web, TLS, SSH)
  - `3: UDP` (User Datagram Protocol - DNS, SSDP, mDNS)
  - `-1: UNKNOWN` (Unobserved fallback)
- **Traffic Scope Encoding**:
  - `0: EXTERNAL` (Flow traverses internet / external perimeter)
  - `1: INTERNAL` (Both source and destination reside within RFC-1918 private subnets)

### Outlier-Resilient Scaling (`RobustScaler`)

Because network telemetry exhibits high positive skewness (e.g. byte throughput skew $> 30$), `StandardScaler` (mean/variance) is heavily distorted by extreme bursts. The pipeline employs `sklearn.preprocessing.RobustScaler` (centering by median, scaling by interquartile range $IQR = Q_3 - Q_1$), ensuring typical flows are not compressed into zero by high-volume transfers.

### How to Run ML Feature Pipeline

**Via Unified CLI**:
```powershell
# Extract and inspect Phase 7 ML feature metrics
.\nexus.bat features

# Or specify scaling strategy
.\nexus.bat features --scaler standard
```

**Via REST API**:
- `GET /api/ml/features/summary` - High-level summary of extraction, counts, encodings, and statistics.
- `GET /api/ml/features/statistics` - Detailed min, max, mean, median, and std for all 9 numerical features.
- `GET /api/ml/features/isolation` - Automated audit verifying 0 TEST records used.

**Via SOC Terminal**:
- Enter `nexus features` inside the web dashboard terminal.

---

## Directory Organization

```text
AI-Based Network Anomaly Detection/
├── nexus.bat                        # Windows unified CLI wrapper
├── nexus.py                         # Unified NEXUS CLI implementation
├── verify_live_flows.py             # Database flow verification script
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── endpoints/
│   │   │   │   ├── dashboard.py     # Live SOC telemetry endpoint
│   │   │   │   ├── devices.py       # Device inventory & profiles
│   │   │   │   ├── ml.py            # Phase 7 ML feature summary & statistics APIs
│   │   │   │   └── traffic.py       # Flow queries, live-monitor & packet-capture APIs
│   │   │   └── router.py            # API routing v1
│   │   ├── core/
│   │   │   ├── config.py            # App settings & CORS
│   │   │   └── database.py          # SQLAlchemy engine & session maker
│   │   ├── models/                  # Device, NetworkEvent, Alert, AnomalyScore, ModelConfig
│   │   ├── schemas/                 # Pydantic v2 validation models
│   │   ├── services/
│   │   │   ├── ml_feature_service.py# Phase 7 Real Live ML feature extraction pipeline
│   │   │   ├── packet_capture.py    # Scapy raw packet sniffer & interface detection
│   │   │   ├── flow_aggregator.py   # ContinuousLiveMonitor & FlowAggregator
│   │   │   ├── ingestion_service.py # Phase 2 dataset pipeline runner
│   │   │   └── live_collector.py    # Host socket sniffer
│   │   └── utils/
│   │       ├── dataset_loader.py    # Safe loader & chunk streamer
│   │       ├── data_validator.py    # Column mapping & type validation
│   │       ├── data_normalizer.py   # Deduplication & cleaning
│   │       └── feature_extractor.py # Rate features & RFC 1918 classifier
│   └── tests/                       # 49 automated unit & integration tests (100% passing)
├── data/
│   ├── raw/                         # Raw datasets & live_capture.csv
│   ├── processed/                   # Cleaned and normalized datasets
│   └── samples/
│       └── sample_flows.csv         # Isolated test dataset (strictly separated from ML pipeline)
├── docs/
│   └── data-pipeline.md             # Technical data pipeline documentation
└── frontend/
    ├── src/
    │   ├── App.tsx                  # SOC Dashboard, Traffic Analytics, Terminal, Live Monitor
    │   ├── main.tsx                 # React entry point
    │   └── styles/index.css         # Minimal monochrome design system
    ├── package.json
    └── vite.config.ts
```

---

## What Is Next? (Phase 8: Isolation Forest Anomaly Detection Engine)

In **Phase 8**, the system will introduce the **Unsupervised Isolation Forest Engine**:
1. **Normal Baseline Training**: Fits `sklearn.ensemble.IsolationForest` strictly on the scaled Phase 7 feature matrix of normal live traffic.
2. **Calibrated Anomaly Scoring**: Normalizes decision function anomaly scores into probabilities $S \in [0.0, 1.0]$.
3. **Feature Attribution (Explainability)**: Computes deviation contributions to identify the exact root causes of anomalous flows.
4. **Risk & Alert Generation**: Automatically maps anomaly scores exceeding configurable thresholds into SOC alerts with severity tiers (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
