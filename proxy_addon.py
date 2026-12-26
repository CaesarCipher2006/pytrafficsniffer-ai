import json
import urllib.request
from mitmproxy import http
from analyzer_engine import BehavioralAIEngine

engine = BehavioralAIEngine()
SERVER_URL = "http://127.0.0.1:8000"
current_gen = 0

def post_json(endpoint: str, payload: dict):
    global current_gen
    try:
        req = urllib.request.Request(
            f"{SERVER_URL}{endpoint}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=0.5) as resp:
            res_data = json.loads(resp.read().decode("utf-8"))
            if "retrain_gen" in res_data and res_data["retrain_gen"] != current_gen:
                current_gen = res_data["retrain_gen"]
                engine.reset_baseline()
    except Exception:
        pass

def server_connected(data):
    """Jaise hi mitmproxy server se connect ho, us IP ko whitelist kar do."""
    if data.server.peername:
        post_json("/whitelist", {"ip": data.server.peername[0]})

def response(flow: http.HTTPFlow):
    server_ip = flow.server_conn.peername[0] if flow.server_conn.peername else "Unknown"
    server_port = flow.server_conn.peername[1] if flow.server_conn.peername else 443
    body = flow.response.content or b""

    std_proto, easy_proto, proto_alert = engine.inspect_real_protocol_and_content(
        "HTTPS (Decrypted)", server_port, body
    )
    behavior = engine.evaluate_behavior(
        "127.0.0.1", server_ip, server_port, body, "HTTPS (Decrypted)", is_outbound=False
    )

    is_alert = proto_alert or behavior["alert"]

    post_json("/ingest", {
        "source": "MITM_PROXY",
        "src_ip": "Local App (Proxied)",
        "dst_ip": server_ip,
        "dst_port": server_port,
        "protocol": "HTTPS",
        "summary": f"{flow.request.method} {flow.request.pretty_url[:65]}",
        "alert": is_alert,
        "standard_view": f"URL: {flow.request.pretty_url}\nStatus: {flow.response.status_code}\n{std_proto}\n{behavior['standard_view']}",
        "easy_view": f"Decrypted HTTPS flow with {flow.request.host}.\n{easy_proto}\n{behavior['easy_view']}"
    })
