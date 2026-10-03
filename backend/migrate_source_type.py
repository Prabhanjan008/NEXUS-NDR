from sqlalchemy import text
from app.core.database import engine

def migrate():
    with engine.connect() as conn:
        try:
            conn.execute(text("ALTER TABLE network_events ADD COLUMN source_type VARCHAR(16) DEFAULT 'LIVE'"))
            conn.commit()
            print("[+] Added source_type column to network_events")
        except Exception as e:
            print(f"[i] network_events alter: {e}")

        try:
            conn.execute(text("ALTER TABLE devices ADD COLUMN source_type VARCHAR(16) DEFAULT 'LIVE'"))
            conn.commit()
            print("[+] Added source_type column to devices")
        except Exception as e:
            print(f"[i] devices alter: {e}")

        # Classify existing records
        conn.execute(text("UPDATE network_events SET source_type = 'TEST' WHERE source_ip LIKE '10.0.0.%'"))
        conn.execute(text("UPDATE devices SET source_type = 'TEST' WHERE ip_address LIKE '10.0.0.%'"))
        conn.execute(text("UPDATE network_events SET source_type = 'LIVE' WHERE source_ip NOT LIKE '10.0.0.%'"))
        conn.execute(text("UPDATE devices SET source_type = 'LIVE' WHERE ip_address NOT LIKE '10.0.0.%'"))
        conn.commit()
        print("[+] Classified existing records into LIVE and TEST")

        # Print summary
        live_events = conn.execute(text("SELECT count(*) FROM network_events WHERE source_type = 'LIVE'")).scalar()
        test_events = conn.execute(text("SELECT count(*) FROM network_events WHERE source_type = 'TEST'")).scalar()
        live_devices = conn.execute(text("SELECT count(*) FROM devices WHERE source_type = 'LIVE'")).scalar()
        test_devices = conn.execute(text("SELECT count(*) FROM devices WHERE source_type = 'TEST'")).scalar()
        print(f"[+] Total Events: {live_events} LIVE, {test_events} TEST")
        print(f"[+] Total Devices: {live_devices} LIVE, {test_devices} TEST")

if __name__ == "__main__":
    migrate()
