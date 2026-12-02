import sqlite3
from pathlib import Path

db_paths = [
    Path("nexus_ndr.db"),
    Path("backend/nexus_ndr.db"),
]

for path in db_paths:
    if not path.exists():
        continue
    print(f"Checking {path}...")
    conn = sqlite3.connect(str(path))
    c = conn.cursor()

    # network_events
    cols = [col[1] for col in c.execute("PRAGMA table_info(network_events)").fetchall()]
    if "duration" not in cols:
        c.execute("ALTER TABLE network_events ADD COLUMN duration FLOAT DEFAULT 0.0")
        print(f"  Added duration to network_events")
    if "source_type" not in cols:
        c.execute("ALTER TABLE network_events ADD COLUMN source_type VARCHAR(16) DEFAULT 'LIVE'")
        print(f"  Added source_type to network_events")
    if "session_id" not in cols:
        c.execute("ALTER TABLE network_events ADD COLUMN session_id VARCHAR(36)")
        print(f"  Added session_id to network_events")

    # devices
    dcols = [col[1] for col in c.execute("PRAGMA table_info(devices)").fetchall()]
    if "source_type" not in dcols:
        c.execute("ALTER TABLE devices ADD COLUMN source_type VARCHAR(16) DEFAULT 'LIVE'")
        print(f"  Added source_type to devices")

    # alerts
    acols = [col[1] for col in c.execute("PRAGMA table_info(alerts)").fetchall()]
    if "session_id" not in acols:
        c.execute("ALTER TABLE alerts ADD COLUMN session_id VARCHAR(36)")
        print(f"  Added session_id to alerts")

    conn.commit()
    conn.close()

print("All migrations completed successfully!")
