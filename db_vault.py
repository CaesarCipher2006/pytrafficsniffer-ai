import csv, io, os, sqlite3
from datetime import datetime
from fastapi import APIRouter
from fastapi.responses import HTMLResponse, StreamingResponse

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "alerts.db")
router = APIRouter()

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS security_events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, event_type TEXT, layer TEXT, process_name TEXT, src_ip TEXT, dst_ip TEXT, dst_port INTEGER, protocol TEXT, summary TEXT, details TEXT)")

init_db()

def log_event(event_type, layer, process_name, src_ip, dst_ip, dst_port, protocol, summary, details):
    try:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("INSERT INTO security_events (timestamp, event_type, layer, process_name, src_ip, dst_ip, dst_port, protocol, summary, details) VALUES (?,?,?,?,?,?,?,?,?,?)", (ts, event_type, layer, process_name, src_ip, dst_ip, dst_port, protocol, summary, details))
    except Exception:
        pass

@router.get("/saved_alerts")
async def get_saved_alerts():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 500").fetchall()
    return {"alerts": [dict(r) for r in rows]}

@router.delete("/saved_alerts/{alert_id}")
async def delete_single_alert(alert_id: int):
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM security_events WHERE id = ?", (alert_id,))
    return {"status": "deleted"}

@router.delete("/saved_alerts")
async def clear_all_saved_alerts():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM security_events")
    return {"status": "cleared"}

@router.get("/export_csv")
async def export_csv():
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute("SELECT id, timestamp, event_type, layer, process_name, src_ip, dst_ip, dst_port, protocol, summary, details FROM security_events ORDER BY id DESC").fetchall()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Timestamp", "Event_Type", "Capture_Layer", "Process_PID", "Source_IP", "Dest_IP", "Dest_Port", "Protocol", "Summary", "Technical_Details"])
    writer.writerows(rows)
    buf.seek(0)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=PyTrafficSniffer_Forensic_Report.csv"})

@router.get("/vault")
async def vault_ui():
    return HTMLResponse(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vault.html")).read())
