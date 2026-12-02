import sqlite3
from app.core.database import Base, engine
import app.models

conn = sqlite3.connect('nexus_ndr.db')
cursor = conn.cursor()

for table_name, table in Base.metadata.tables.items():
    cursor.execute(f"PRAGMA table_info({table_name})")
    existing_cols = {r[1] for r in cursor.fetchall()}
    model_cols = {c.name for c in table.columns}
    missing = model_cols - existing_cols
    print(f"Table '{table_name}': model has {len(model_cols)} cols, db has {len(existing_cols)} cols. Missing in DB: {missing}")
