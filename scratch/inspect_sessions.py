import sqlite3

conn = sqlite3.connect('nexus_ndr.db')
c = conn.cursor()
c.execute('''
    SELECT substr(started_at, 12, 5) as time_label, flow_count, normal_count, anomalous_count
    FROM monitoring_sessions 
    WHERE flow_count > 0 
    ORDER BY started_at DESC 
    LIMIT 8
''')
sessions = c.fetchall()
print("Recent sessions (reversed):", list(reversed(sessions)))

