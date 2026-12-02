import sqlite3, json
from pathlib import Path
DB = Path(__file__).parent / "extguard.db"
def connect():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
def init_db():
    with connect() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS scans(
          id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL,
          extension_name TEXT, classification TEXT, risk_score INTEGER,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP, result_json TEXT NOT NULL)""")
def save_scan(filename, result):
    with connect() as c:
        cur=c.execute("INSERT INTO scans(filename,extension_name,classification,risk_score,result_json) VALUES(?,?,?,?,?)",
          (filename,result["name"],result["classification"],result["risk_score"],json.dumps(result)))
        return cur.lastrowid
def list_scans():
    with connect() as c: return [dict(x) for x in c.execute("SELECT id,filename,extension_name,classification,risk_score,created_at FROM scans ORDER BY id DESC")]
def get_scan(i):
    with connect() as c:
        r=c.execute("SELECT * FROM scans WHERE id=?",(i,)).fetchone()
        return dict(r) if r else None
