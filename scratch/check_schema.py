import sqlite3

conn = sqlite3.connect('nexus_ndr.db')
cursor = conn.cursor()
tables = [r[0] for r in cursor.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
print('Tables:', tables)
if 'network_events' in tables:
    cols = [r[1] for r in cursor.execute("PRAGMA table_info(network_events)").fetchall()]
    print('network_events columns:', cols)
if 'alerts' in tables:
    cols = [r[1] for r in cursor.execute("PRAGMA table_info(alerts)").fetchall()]
    print('alerts columns:', cols)
if 'monitoring_sessions' in tables:
    cols = [r[1] for r in cursor.execute("PRAGMA table_info(monitoring_sessions)").fetchall()]
    print('monitoring_sessions columns:', cols)
