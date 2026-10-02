# NEXUS-NDR — Data Pipeline Directory Structure

This directory structure organizes network flow captures, processed feature matrices, and test fixtures for the NEXUS-NDR platform.

```
data/
├── raw/             # Raw, unprocessed network-flow CSVs (e.g. CIC-IDS2017)
├── processed/       # Cleaned, normalized, and feature-engineered datasets
└── samples/         # Small synthetic test datasets for CI/CD and verification
```

## How to Run Ingestion

### CLI Ingestion Command:
```powershell
# Ingest the test sample dataset:
python -m app.services.ingestion_service --file data/samples/sample_flows.csv

# Ingest a custom raw dataset:
python -m app.services.ingestion_service --file data/raw/Monday-WorkingHours.pcap_ISCX.csv --dataset-type CIC-IDS2017
```

### REST API Ingestion:
```http
POST /api/traffic/ingest
Content-Type: application/json

{
  "file_path": "data/samples/sample_flows.csv",
  "dataset_type": "standard"
}
```

## Expected Flow Fields (Canonical)
The ingestion pipeline automatically maps varying vendor column names to canonical NEXUS-NDR fields:

| Canonical Field | Description | Type |
|---|---|---|
| `src_ip` | Source IP Address (IPv4/IPv6) | String |
| `dst_ip` | Destination IP Address (IPv4/IPv6) | String |
| `src_port` | Source Port (0–65535) | Integer |
| `dst_port` | Destination Port (0–65535) | Integer |
| `protocol` | Network Protocol (TCP, UDP, ICMP) | String |
| `timestamp` | Flow Start Timestamp (ISO-8601) | Timestamp |
| `duration` | Flow Duration in milliseconds | Float |
| `packets` | Total Packets Transferred | Integer |
| `bytes` | Total Bytes Transferred | Integer |
