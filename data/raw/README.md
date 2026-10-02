# NEXUS-NDR — Raw Datasets Directory (`data/raw/`)

## Purpose
This directory is designated for raw, uncleaned network capture flow files (CSV format). 

## Recommended Public Datasets
NEXUS-NDR is designed to ingest standard network flow telemetry. Recommended public datasets include:

1. **CIC-IDS2017 (Canadian Institute for Cybersecurity)**
   - **Official Source**: [UNB CIC-IDS2017 Dataset](https://www.unb.ca/cic/datasets/ids-2017.html)
   - **Recommended File**: `Monday-WorkingHours.pcap_ISCX.csv` (contains 100% benign baseline enterprise activity).
   - **Placement**: Place downloaded CSVs in this folder (e.g., `data/raw/Monday-WorkingHours.pcap_ISCX.csv`).

2. **CSE-CIC-IDS2018**
   - **Official Source**: [UNB CSE-CIC-IDS2018 Dataset](https://www.unb.ca/cic/datasets/ids-2018.html)
   - **Placement**: `data/raw/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`

3. **Custom NetFlow / Zeek / Suricata Flows**
   - Place any CSV export with source/destination IPs, ports, protocols, timestamps, durations, and byte/packet counters here.

## Data Security & Handling
- Raw datasets are treated as **untrusted inputs**.
- The ingestion pipeline validates, cleans, and sanitizes every record before persisting to PostgreSQL.
- Files placed here will be processed by the ingestion engine and saved to `data/processed/`.
