import httpx

client = httpx.Client(base_url="http://127.0.0.1:8000")

print("============================================================")
print("              NEXUS-NDR LIVE DEMONSTRATION")
print("============================================================")

print("\n[+] 1. FASTAPI & DATABASE READINESS")
health = client.get("/health").json()
print(f"Status: {health['status'].upper()} | Database: {health['database'].upper()} | Version: {health['version']}")

print("\n[+] 2. SYSTEM TELEMETRY & STATUS CARDS")
stats = client.get("/api/dashboard/stats").json()
print(f"FastAPI Backend:       ONLINE")
print(f"PostgreSQL/SQLite:     CONNECTED")
print(f"ML Anomaly Engine:     {stats['ml_engine_status']} ({stats['ml_engine_note']})")
print(f"Traffic Pipeline:      {stats['traffic_pipeline_status']}")
print(f"Monitored Devices:     {stats['devices_count']}")
print(f"Network Flow Events:   {stats['events_count']:,}")
print(f"Internal vs External:  {stats['internal_flows']:,} Internal / {stats['external_flows']:,} External")
print(f"Total Traffic Volume:  {stats['total_packets']:,} packets / {stats['total_bytes']/(1024*1024):.2f} MB")

print("\n[+] 3. PROTOCOL BREAKDOWN & TOP COMMUNICATORS")
analytics = client.get("/api/traffic/analytics").json()
print(f"Protocol Breakdown:    {analytics.get('protocol_distribution')}")
print(f"Scope Counts:          {analytics.get('internal_flows')} Internal / {analytics.get('external_flows')} External")
print("Top 3 Source Devices:")
for d in analytics.get("top_source_devices", [])[:3]:
    print(f"  - {d.get('device_id', 'UNKNOWN')} ({d.get('ip')}): {d.get('events')} flows, {d.get('total_bytes', 0)/(1024*1024):.2f} MB")

print("\n[+] 4. RAW FLOW TELEMETRY (EXTERNAL EGRESS)")
ext = client.get("/api/traffic?traffic_scope=EXTERNAL&limit=3").json()
for ev in ext["items"]:
    print(f"  {ev['timestamp']} | {ev['source_ip']}:{ev['source_port']} -> {ev['destination_ip']}:{ev['destination_port']} | {ev['protocol']} | {ev['packet_count']} pkts | {ev['byte_count']} bytes | Rate: {ev['bytes_per_sec']:.1f} B/s")

print("\n[+] 5. DEVICE INVENTORY REPOSITORY")
devs = client.get("/api/devices?limit=6").json()
for dev in devs["items"]:
    print(f"  ID: {dev['device_id']:<15} IP: {dev['ip_address']:<15} Events: {dev['event_count']:<5} Dsts: {dev['unique_destinations']:<4} Sent: {dev['bytes_sent']/(1024*1024):.2f} MB")

print("\n============================================================")
print("  LIVE DEMO ACCESS URLS:")
print("  - Web Dashboard:     http://localhost:5173")
print("  - Backend API:       http://localhost:8000")
print("  - Interactive Docs:  http://localhost:8000/docs")
print("============================================================")
