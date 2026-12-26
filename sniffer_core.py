import db_vault
import asyncio
import os
import re
import subprocess
import threading
import time
import psutil
from fastapi import FastAPI, WebSocket
from fastapi.responses import HTMLResponse
from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, Ether
from analyzer_engine import BehavioralAIEngine

import csv
import io
import sqlite3
from datetime import datetime
from fastapi.responses import StreamingResponse

DB_PATH = "alerts.db"

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            layer TEXT,
            process_name TEXT,
            src_ip TEXT,
            dst_ip TEXT,
            dst_port INTEGER,
            protocol TEXT,
            summary TEXT,
            details TEXT
        )""")

init_db()

def log_security_event(event_type, layer, process_name, src_ip, dst_ip, dst_port, protocol, summary, details):
    try:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "INSERT INTO security_events (timestamp, event_type, layer, process_name, src_ip, dst_ip, dst_port, protocol, summary, details) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (ts, event_type, layer, process_name, src_ip, dst_ip, dst_port, protocol, summary, details)
            )
    except Exception:
        pass

app = FastAPI()
app.include_router(db_vault.router)
engine = BehavioralAIEngine()
clients = []
proxied_destinations = {}
blocked_ips = set()
packet_queue = asyncio.Queue()
retrain_generation = 0

@app.post("/whitelist")
async def whitelist_ip(data: dict):
    proxied_destinations[data["ip"]] = time.time()
    return {"status": "whitelisted"}

@app.post("/ingest")
async def ingest_mitm_flow(data: dict):
    proxied_destinations[data["dst_ip"]] = time.time()
    data.setdefault("app_name", "Proxied Browser/App")
    if data.get("alert"): log_security_event("ALERT", data.get("source","MITM"), data.get("app_name","Unknown"), data.get("src_ip",""), data.get("dst_ip",""), data.get("dst_port",0), data.get("protocol","HTTPS"), data.get("summary",""), data.get("standard_view",""))
    if data.get('alert'): db_vault.log_event('ALERT', data.get('source','MITM'), data.get('app_name',''), data.get('src_ip',''), data.get('dst_ip',''), data.get('dst_port',0), data.get('protocol','HTTPS'), data.get('summary',''), data.get('standard_view',''))
    await packet_queue.put(data)
    return {"status": "ok", "retrain_gen": retrain_generation}

@app.post("/retrain")
async def retrain_baseline():
    global retrain_generation
    retrain_generation += 1
    engine.reset_baseline()
    return {"status": "retraining_started", "retrain_gen": retrain_generation}

@app.post("/block_ip")
async def block_destination_ip(data: dict):
    target_ip = data.get("dst_ip", "")
    # Safety guard: protect localhost and local router subnet
    if not target_ip or target_ip.startswith(("127.", "192.168.", "10.", "224.", "239.", "255.")):
        return {"status": "error", "message": f"Safety Guard: Cannot block local/multicast IP ({target_ip})."}
    if target_ip in blocked_ips:
        return {"status": "already_blocked", "message": f"IP {target_ip} is already blocked in firewall."}
    try:
        subprocess.run(["iptables", "-A", "OUTPUT", "-d", target_ip, "-j", "DROP"], check=True)
        blocked_ips.add(target_ip)
        db_vault.log_event('IPS_BLOCK_IP', 'FIREWALL', data.get('app_name',''), data.get('src_ip',''), target_ip, 0, '', f'Blocked {target_ip}', 'Dropped via iptables')
        log_security_event("IPS_BLOCK_IP", "FIREWALL", data.get("app_name",""), data.get("src_ip",""), target_ip, data.get("dst_port",0), data.get("protocol",""), f"Blocked IP {target_ip}", "Outbound traffic dropped via iptables")
        return {"status": "blocked", "message": f"FIREWALL ACTIVE: Outbound traffic to {target_ip} is now DROPPED."}
    except Exception as e:
        return {"status": "error", "message": f"Firewall error: {e}"}

@app.post("/kill_process")
async def kill_offending_process(data: dict):
    app_str = data.get("app_name", "")
    match = re.search(r"PID (\d+)", app_str)
    if not match:
        return {"status": "error", "message": "No user Process ID found for this packet."}
    pid = int(match.group(1))
    if pid <= 100 or pid == os.getpid():
        return {"status": "error", "message": f"Safety Guard: Cannot terminate protected system PID {pid}."}
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        proc.terminate()
        log_security_event("IPS_KILL_PROCESS", "HOST_IPS", app_str, data.get("src_ip",""), data.get("dst_ip",""), data.get("dst_port",0), data.get("protocol",""), f"Terminated {name} (PID {pid})", "Offending process terminated via psutil")
        return {"status": "killed", "message": f"PROCESS TERMINATED: Stopped '{name}' (PID {pid})."}
    except Exception as e:
        return {"status": "error", "message": f"Could not stop PID {pid}: {e}"}

@app.post("/ask_ai")
async def ask_ai_endpoint(packet_data: dict):
    loop = asyncio.get_running_loop()
    reply = await loop.run_in_executor(None, engine.ask_local_ai, packet_data)
    return {"ai_analysis": reply}

@app.get("/export_csv")
async def export_csv():
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute("SELECT id, timestamp, event_type, layer, process_name, src_ip, dst_ip, dst_port, protocol, summary, details FROM security_events ORDER BY id DESC").fetchall()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Timestamp", "Event_Type", "Capture_Layer", "Process_PID", "Source_IP", "Dest_IP", "Dest_Port", "Protocol", "Summary", "Technical_Details"])
    writer.writerows(rows)
    buf.seek(0)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=PyTrafficSniffer_Forensic_Report.csv"})

@app.get("/")
async def get_ui():
    with open("index.html", "r", encoding="utf-8") as f:
        return HTMLResponse(f.read())

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    clients.append(ws)
    try:
        while True:
            await ws.receive_text()
    except Exception:
        if ws in clients:
            clients.remove(ws)

async def broadcaster():
    while True:
        pkt_info = await packet_queue.get()
        for ws in list(clients):
            try:
                await ws.send_json(pkt_info)
            except Exception:
                pass

def is_whitelisted(ip: str) -> bool:
    ts = proxied_destinations.get(ip)
    return ts is not None and (time.time() - ts) < 60

def process_wire_packet(pkt):
    if not pkt.haslayer(IP):
        return

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    src_mac = pkt[Ether].src if pkt.haslayer(Ether) else None

    if dst_ip == "127.0.0.1" or src_ip == "127.0.0.1":
        return

    is_outbound = not dst_ip.startswith(("192.168.", "10.", "172.16."))
    proto = "TCP" if pkt.haslayer(TCP) else ("UDP" if pkt.haslayer(UDP) else "OTHER")
    src_port = pkt[TCP].sport if pkt.haslayer(TCP) else (pkt[UDP].sport if pkt.haslayer(UDP) else 0)
    dst_port = pkt[TCP].dport if pkt.haslayer(TCP) else (pkt[UDP].dport if pkt.haslayer(UDP) else 0)
    raw_payload = bytes(pkt[TCP].payload) if pkt.haslayer(TCP) else (bytes(pkt[UDP].payload) if pkt.haslayer(UDP) else b"")

    local_port = src_port if is_outbound else dst_port
    app_name = engine.get_process_by_port(local_port, proto)

    std_ip, easy_ip, ip_alert = engine.check_ip_authenticity(src_ip, dst_ip, src_mac)

    bypass_alert = False
    std_bypass, easy_bypass = "", ""
    if is_outbound and dst_port in (80, 443):
        is_new_tcp = pkt.haslayer(TCP) and pkt[TCP].flags == "S"
        is_quic_udp = pkt.haslayer(UDP) and len(raw_payload) > 0
        if is_new_tcp or is_quic_udp:
            time.sleep(0.05)
            if not is_whitelisted(dst_ip):
                bypass_alert = True
                mode = "UDP/QUIC (HTTP/3)" if is_quic_udp else "Direct TCP"
                std_bypass = f"PROXY BYPASS ({mode}) by [{app_name}]: Connection to {dst_ip}:{dst_port} skipped MITM proxy!"
                easy_bypass = f"Sneaky Connection Alert: The app '{app_name}' used {mode} to skip your proxy monitor and connect directly to {dst_ip}."

    dns_alert = False
    std_dns, easy_dns = "", ""
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        qname = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
        proto = "DNS"
        if len(qname) > 55:
            dns_alert = True
            std_dns = f"DNS TUNNELING SUSPECTED by [{app_name}] (Length {len(qname)}): {qname}"
            easy_dns = f"Hidden DNS Tunnel Alert: '{app_name}' looked up an unusually long domain ({qname[:30]}...). Attackers sometimes hide stolen data inside long DNS names."
        else:
            std_dns = f"DNS Query by [{app_name}]: {qname}"
            easy_dns = f"Website Address Lookup: '{app_name}' is looking up the IP address for {qname}."

    std_proto, easy_proto, proto_alert = engine.inspect_real_protocol_and_content(proto, dst_port, raw_payload)
    behavior = engine.evaluate_behavior(src_ip, dst_ip, dst_port, raw_payload, proto, is_outbound)

    is_alert = ip_alert or bypass_alert or dns_alert or proto_alert or behavior["alert"]

    std_lines = [f"Process Attribution: {app_name}"] + [x for x in [std_ip, std_bypass, std_dns, std_proto, behavior["standard_view"]] if x]
    easy_lines = [f"App Responsible: {app_name}"] + [x for x in [easy_ip, easy_bypass, easy_dns, easy_proto, behavior["easy_view"]] if x]

    event = {
        "source": "WIRE_SNIFFER",
        "app_name": app_name,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": proto,
        "summary": f"[{app_name}] {src_ip} -> {dst_ip}:{dst_port} ({proto})",
        "alert": is_alert,
        "standard_view": "\n".join(std_lines),
        "easy_view": "\n".join(easy_lines)
    }
    if is_alert: log_security_event("ALERT", "WIRE_SNIFFER", app_name, src_ip, dst_ip, dst_port, proto, event["summary"], event["standard_view"])
    if is_alert: db_vault.log_event('ALERT', 'WIRE_SNIFFER', app_name, src_ip, dst_ip, dst_port, proto, event['summary'], event['standard_view'])
    loop.call_soon_threadsafe(packet_queue.put_nowait, event)

@app.on_event("startup")
async def start_background_tasks():
    global loop
    loop = asyncio.get_running_loop()
    asyncio.create_task(broadcaster())
    threading.Thread(target=lambda: sniff(prn=process_wire_packet, store=False), daemon=True).start()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
