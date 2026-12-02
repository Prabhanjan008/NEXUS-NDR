import sqlite3

conn = sqlite3.connect('nexus_ndr.db')
cursor = conn.cursor()

try:
    cursor.execute("ALTER TABLE network_events ADD COLUMN session_id VARCHAR(36)")
    print("Added session_id to network_events")
except Exception as e:
    print("network_events alter error/already added:", e)

try:
    cursor.execute("CREATE INDEX IF NOT EXISTS ix_network_events_session_id ON network_events (session_id)")
    print("Created index on network_events(session_id)")
except Exception as e:
    print("index error:", e)

try:
    cursor.execute("ALTER TABLE alerts ADD COLUMN session_id VARCHAR(36)")
    print("Added session_id to alerts")
except Exception as e:
    print("alerts alter error/already added:", e)

try:
    cursor.execute("CREATE INDEX IF NOT EXISTS ix_alerts_session_id ON alerts (session_id)")
    print("Created index on alerts(session_id)")
except Exception as e:
    print("index error:", e)

conn.commit()
conn.close()
print("Migration completed.")
