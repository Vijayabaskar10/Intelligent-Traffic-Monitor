import sqlite3
import os

# Establish absolute static paths across the local execution footprint
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "traffic.db")

def init_db():
    print(f"[*] Compiling database tracking profile at: {DB_PATH}")
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Generate the packet capture ledger table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS packets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            protocol TEXT,
            src_ip TEXT,
            dst_ip TEXT,
            length INTEGER
        )
    """)
    
    # Generate the live incident anomaly log table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            alert_type TEXT,
            src_ip TEXT,
            description TEXT
        )
    """)
    
    conn.commit()
    conn.close()
    print("[+] Database storage layout ready and optimized.")

if __name__ == "__main__":
    init_db()