import sqlite3

conn = sqlite3.connect('nexus_ndr.db')
cursor = conn.cursor()

query = """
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
"""

cursor.execute(query)
rows = cursor.fetchall()

fmt = "{:<38} {:<20} {:<16} {:<16} {:<6} {:<6} {:<6} {:<5} {:<8} {:<8} {}"
print(fmt.format("ID", "TIMESTAMP", "SOURCE_IP", "DEST_IP", "SPORT", "DPORT", "PROTO", "PKTS", "BYTES", "DURATION", "SOURCE_TYPE"))
print("-" * 140)
for r in rows:
    print(fmt.format(str(r[0]), str(r[1]), str(r[2]), str(r[3]), str(r[4]), str(r[5]), str(r[6]), str(r[7]), str(r[8]), str(r[9]), str(r[10])))

conn.close()
