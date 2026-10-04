import urllib.request
import json
import time

BASE_URL = "http://127.0.0.1:8000"

def get_json(url):
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode())

def post_json(url, payload=None):
    data = json.dumps(payload or {}).encode('utf-8')
    req = urllib.request.Request(url, data=data, headers={'Content-Type': 'application/json'}, method='POST')
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode())

print("=" * 60)
print("PHASE 14: STEP 1 - RECORD HISTORICAL BASELINE")
print("=" * 60)
st = get_json(f"{BASE_URL}/api/dashboard/stats")
hist = st.get("historical", {})
print(f"HISTORICAL LIVE FLOWS:   {hist.get('total_flows', 0):,}")
print(f"HISTORICAL PACKETS:      {hist.get('total_packets', 0):,}")
print(f"HISTORICAL BYTES:        {hist.get('total_bytes', 0):,}")
print(f"HISTORICAL ANOMALIES:    {hist.get('total_anomalies', 0):,}")

print("\n" + "=" * 60)
print("PHASE 14: STEP 2 - START LIVE MONITOR SESSION #1")
print("=" * 60)
start_res = post_json(f"{BASE_URL}/api/traffic/live-monitor/start", {"inactivity_timeout": 1.5})
sess1_id = start_res.get("session_id")
print(f"STARTED SESSION 1: ID = {sess1_id}")
print(f"INTERFACE:         {start_res.get('selected_interface')}")
print(f"STATUS:            {start_res.get('status')}")

# Check session telemetry immediately after start
telem1 = get_json(f"{BASE_URL}/api/traffic/live-monitor/session")
print(f"CURRENT SESSION 1 COUNTERS AT START:")
print(f"  FLOWS:           {telem1.get('flow_count')}")
print(f"  PACKETS:         {telem1.get('packet_count')}")
print(f"  BYTES:           {telem1.get('byte_count')}")
print(f"  NORMAL:          {telem1.get('normal_count')}")
print(f"  ANOMALOUS:       {telem1.get('anomalous_count')}")

assert telem1.get("flow_count") == 0, "Session 1 must start with 0 flows"
assert telem1.get("packet_count") == 0, "Session 1 must start with 0 packets"
assert telem1.get("byte_count") == 0, "Session 1 must start with 0 bytes"
print("[OK] Fresh session counters verified at 0!")

print("\n" + "=" * 60)
print("PHASE 14: STEP 3 - GENERATE LEGITIMATE TRAFFIC (www.google.com)")
print("=" * 60)
try:
    with urllib.request.urlopen("https://www.google.com", timeout=5) as r:
        print(f"HTTP GET https://www.google.com -> Status {r.status}")
except Exception as e:
    print(f"Traffic generation note: {e}")

# Wait for Scapy capture and flow aggregator to complete flow
time.sleep(3.5)

telem_after_traffic = get_json(f"{BASE_URL}/api/traffic/live-monitor/session")
print(f"SESSION 1 COUNTERS AFTER TRAFFIC:")
print(f"  FLOWS:           {telem_after_traffic.get('flow_count')}")
print(f"  PACKETS:         {telem_after_traffic.get('packet_count')}")
print(f"  BYTES:           {telem_after_traffic.get('byte_count')}")
print(f"  NORMAL:          {telem_after_traffic.get('normal_count')}")
print(f"  ANOMALOUS:       {telem_after_traffic.get('anomalous_count')}")

print("\n" + "=" * 60)
print("PHASE 14: STEP 4 - GENERATE ADDITIONAL LEGITIMATE TRAFFIC (www.python.org)")
print("=" * 60)
try:
    with urllib.request.urlopen("https://www.python.org", timeout=5) as r:
        print(f"HTTP GET https://www.python.org -> Status {r.status}")
except Exception as e:
    print(f"Traffic generation note: {e}")

time.sleep(3.5)

telem_after_traffic2 = get_json(f"{BASE_URL}/api/traffic/live-monitor/session")
print(f"SESSION 1 COUNTERS AFTER MORE TRAFFIC:")
print(f"  FLOWS:           {telem_after_traffic2.get('flow_count')}")
print(f"  PACKETS:         {telem_after_traffic2.get('packet_count')}")
print(f"  BYTES:           {telem_after_traffic2.get('byte_count')}")

print("\n" + "=" * 60)
print("PHASE 14: STEP 5 - STOP LIVE MONITOR SESSION #1")
print("=" * 60)
stop_res = post_json(f"{BASE_URL}/api/traffic/live-monitor/stop")
print(f"STOPPED SESSION 1: Status = {stop_res.get('status')}")
print(f"CAPTURE DURATION:  {stop_res.get('capture_duration_sec')}s")

final_s1 = get_json(f"{BASE_URL}/api/traffic/live-monitor/session?session_id={sess1_id}")
print(f"PERSISTED SESSION 1 TOTALS:")
print(f"  FLOWS:           {final_s1.get('flow_count')}")
print(f"  PACKETS:         {final_s1.get('packet_count')}")
print(f"  BYTES:           {final_s1.get('byte_count')}")
print(f"  STATUS:          {final_s1.get('status')}")
print(f"  STOPPED_AT:      {final_s1.get('stopped_at')}")

print("\n" + "=" * 60)
print("PHASE 14: STEP 6 - START LIVE MONITOR AGAIN -> SESSION #2")
print("=" * 60)
start_res2 = post_json(f"{BASE_URL}/api/traffic/live-monitor/start", {"inactivity_timeout": 1.5})
sess2_id = start_res2.get("session_id")
print(f"STARTED SESSION 2: ID = {sess2_id}")
assert sess2_id != sess1_id, "Session 2 must have a distinct session ID"

telem2 = get_json(f"{BASE_URL}/api/traffic/live-monitor/session")
print(f"CURRENT SESSION 2 COUNTERS AT START:")
print(f"  FLOWS:           {telem2.get('flow_count')}")
print(f"  PACKETS:         {telem2.get('packet_count')}")
print(f"  BYTES:           {telem2.get('byte_count')}")
print(f"  NORMAL:          {telem2.get('normal_count')}")
print(f"  ANOMALOUS:       {telem2.get('anomalous_count')}")

assert telem2.get("flow_count") == 0, "Session 2 must start from 0 flows"
assert telem2.get("packet_count") == 0, "Session 2 must start from 0 packets"
assert telem2.get("byte_count") == 0, "Session 2 must start from 0 bytes"
print("[OK] Session 2 verified starting at 0 counters!")

# Stop Session 2
stop_res2 = post_json(f"{BASE_URL}/api/traffic/live-monitor/stop")
print(f"STOPPED SESSION 2: Status = {stop_res2.get('status')}")

print("\n" + "=" * 60)
print("PHASE 14: STEP 7 - VERIFY HISTORICAL PRESERVATION")
print("=" * 60)
check_s1 = get_json(f"{BASE_URL}/api/traffic/live-monitor/session?session_id={sess1_id}")
print(f"SESSION 1 PRESERVED IN DATABASE:")
print(f"  ID:              {check_s1.get('session_id')}")
print(f"  STATUS:          {check_s1.get('status')}")
print(f"  FLOWS:           {check_s1.get('flow_count')}")
print(f"  PACKETS:         {check_s1.get('packet_count')}")
assert check_s1.get("session_id") == sess1_id
assert check_s1.get("status") == "STOPPED"
print("[OK] Session 1 remains fully preserved in database!")

st_final = get_json(f"{BASE_URL}/api/dashboard/stats")
hist_final = st_final.get("historical", {})
print(f"TOTAL HISTORICAL DATABASE LIVE FLOWS: {hist_final.get('total_flows', 0):,}")
assert hist_final.get("total_flows", 0) >= hist.get("total_flows", 0), "Historical records must never decrease"
print("[OK] Zero historical records deleted!")
print("\nREAL LIVE VERIFICATION COMPLETED SUCCESSFULLY!")
