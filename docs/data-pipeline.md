# NEXUS-NDR — Network Data Pipeline Architecture

## 1. Pipeline Overview
The NEXUS-NDR Network Data Pipeline is an asynchronous, modular ingestion and feature-engineering subsystem designed to translate raw, multi-vendor network flow records into structured, canonical security telemetry.

```
       [ Raw Network-Flow Dataset (CSV / PCAP-Derived) ]
                               │
                               ▼
                   ┌───────────────────────┐
                   │     DatasetLoader     │  (Path Traversal Guard, Safe Chunks)
                   └───────────┬───────────┘
                               │
                               ▼
                   ┌───────────────────────┐
                   │     DataValidator     │  (Schema Profiles, Canonical Mapping)
                   └───────────┬───────────┘
                               │
                               ▼
                   ┌───────────────────────┐
                   │    DataNormalizer     │  (Deduplication, Infs/NaNs, Cleaning Report)
                   └───────────┬───────────┘
                               │
                               ▼
                   ┌───────────────────────┐
                   │  FeatureEngineering   │  (Volumetric Rates, RFC 1918 Scope, Ports)
                   └───────────┬───────────┘
                               │
                               ▼
                   ┌───────────────────────┐
                   │ Device Identification │  (IP Tracking, Sent Counters, Unique Dsts)
                   └───────────┬───────────┘
                               │
                               ▼
                   ┌───────────────────────┐
                   │  PostgreSQL / SQLite  │  (Batched NetworkEvents & Devices)
                   └───────────┬───────────┘
                               │
                               ▼
                   ┌───────────────────────┐
                   │  FastAPI REST Telemetry│  (/api/traffic, /api/devices, /api/dashboard)
                   └───────────┬───────────┘
                               │
                               ▼
                   ┌───────────────────────┐
                   │ SOC Terminal Dashboard│  (React UI + Real Telemetry Stream)
                   └───────────────────────┘
```

---

## 2. Core Processing Stages

### Stage 1: Safe Dataset Loading (`DatasetLoader`)
- **Path Traversal Protection**: Enforces containment within approved directories (`data/raw/`, `data/samples/`).
- **Input Sanitization**: Detects empty or malformed files without terminating the backend daemon.
- **Chunked Processing**: Streams high-volume captures efficiently using configurable chunk sizes (`read_csv(chunksize=...)`).

### Stage 2: Column Mapping & Schema Normalization (`DataValidator`)
Different flow generators (e.g. CICFlowMeter, Zeek, NetFlow) use varying column names. The pipeline uses automatic schema detection and mapping to canonical fields:
- ` Source IP` / `id.orig_h` $\to$ `src_ip`
- ` Destination IP` / `id.resp_h` $\to$ `dst_ip`
- ` Source Port` / `id.orig_p` $\to$ `src_port`
- ` Destination Port` / `id.resp_p` $\to$ `dst_port`
- ` Protocol` / `proto` $\to$ `protocol` (numeric protocols 6, 17, 1 mapped to TCP, UDP, ICMP)
- ` Flow Duration` $\to$ `duration`
- ` Total Fwd Packets` $\to$ `packets`
- ` Total Length of Fwd Packets` $\to$ `bytes`

### Stage 3: Data Cleaning & Audit Reporting (`DataNormalizer`)
- Removes exact duplicate flow rows.
- Replaces infinite values (`np.inf`) and missing numbers (`NaN`) with safe defaults.
- Validates IPv4/IPv6 address strings.
- Produces a detailed `CleaningReport`:
  - `rows_received`: Total records in file
  - `rows_valid`: Clean records retained
  - `rows_removed`: Malformed rows discarded
  - `missing_values`: Null or infinite instances repaired
  - `duplicate_rows`: Redundant records eliminated

### Stage 4: Feature Engineering (`FeatureEngineering`)
Derived features computed on clean flows:
- **Volumetric Rates**:
  $$\text{packets\_per\_sec} = \frac{\text{packet\_count}}{\max(\text{duration}/1000, 0.001)}$$
  $$\text{bytes\_per\_sec} = \frac{\text{byte\_count}}{\max(\text{duration}/1000, 0.001)}$$
  $$\text{bytes\_per\_packet} = \frac{\text{byte\_count}}{\max(\text{packet\_count}, 1)}$$
- **RFC 1918 Scope Classification**:
  - `INTERNAL`: Both source and destination in `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`.
  - `EXTERNAL`: Perimeter-crossing communication.
- **Port Categorization**:
  - `WELL_KNOWN`: $0–1023$
  - `REGISTERED`: $1024–49151$
  - `DYNAMIC_EPHEMERAL`: $49152–65535$
- **Asset Behavioral Metrics**:
  - `connection_frequency`: Total flows initiated by source IP.
  - `unique_destinations`: Count of distinct destination IPs contacted.

### Stage 5: Device Identification & Database Persistence
- Registers unseen devices in the `devices` table with initial timestamps.
- Updates existing devices with running event counts, bytes sent, packets sent, and last-seen timestamps.
- Batch-inserts normalized flow records into `network_events` table using SQLAlchemy bulk operations.

---

## 3. Ingestion Commands & APIs

### CLI Execution:
```powershell
# Ingest sample test flows:
python -m app.services.ingestion_service --file data/samples/sample_flows.csv

# Ingest CIC-IDS2017 raw capture:
python -m app.services.ingestion_service --file data/raw/Monday-WorkingHours.pcap_ISCX.csv --dataset-type CIC-IDS2017
```

### REST API:
- `POST /api/traffic/ingest`
- `GET /api/traffic/ingestion/status`
- `GET /api/traffic?page=1&limit=50&traffic_scope=EXTERNAL`
- `GET /api/traffic/analytics`
- `GET /api/devices`
- `GET /api/dashboard/stats`
