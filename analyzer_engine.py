import psutil
import ipaddress
import math
import time
import requests
import numpy as np
from collections import Counter, defaultdict
from sklearn.ensemble import IsolationForest
import magic

class BehavioralAIEngine:
    def __init__(self):
        self.flow_stats = defaultdict(lambda: {
            "last_seen": 0.0,
            "bytes_out": 0,
            "bytes_in": 0,
            "intervals": [],
            "packet_count": 0
        })
        self.arp_table = {}
        self.training_buffer = []
        self.model = IsolationForest(contamination=0.05, random_state=42)
        self.is_trained = False
        self.baseline_target = 100


    def get_process_by_port(self, local_port: int, proto: str = "TCP") -> str:
        """Maps a local network port to the exact Linux app name and PID."""
        if not local_port:
            return "kernel/system"
        kind = "udp" if proto == "UDP" else "tcp"
        try:
            for conn in psutil.net_connections(kind=kind):
                if conn.laddr and conn.laddr.port == local_port and conn.pid:
                    proc = psutil.Process(conn.pid)
                    return f"{proc.name()} (PID {conn.pid})"
        except Exception:
            pass
        return "system/unknown"

    def reset_baseline(self):
        self.flow_stats.clear()
        self.training_buffer.clear()
        self.model = IsolationForest(contamination=0.05, random_state=42)
        self.is_trained = False

    def calculate_entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        length = len(data)
        return -sum((c / length) * math.log2(c / length) for c in counts.values())

    def check_ip_authenticity(self, src_ip: str, dst_ip: str, src_mac: str = None):
        if src_mac and src_ip != "0.0.0.0":
            if src_ip in self.arp_table and self.arp_table[src_ip] != src_mac:
                return (
                    f"ALERT: ARP/IP Spoofing detected for {src_ip} (MAC changed from {self.arp_table[src_ip]} to {src_mac})",
                    f"Imposter Warning: Two different devices on your Wi-Fi are claiming the same IP ({src_ip}). Someone may be trying to intercept your traffic.",
                    True
                )
            self.arp_table[src_ip] = src_mac

        try:
            dst_obj = ipaddress.ip_address(dst_ip)
            if dst_obj.is_loopback or dst_obj.is_link_local or dst_obj.is_unspecified:
                return (
                    f"Suspicious Routing: Outbound packet targeting reserved/bogon IP {dst_ip}",
                    f"Invalid Address Alert: This packet is heading to a reserved address ({dst_ip}) that should not appear on the public internet.",
                    True
                )
        except ValueError:
            pass

        return (
            f"IP Verified: {src_ip} -> {dst_ip}",
            "Genuine Network Addresses: Both the sender and receiver IP addresses are valid.",
            False
        )

    def inspect_real_protocol_and_content(self, claimed_proto: str, dst_port: int, payload: bytes):
        if not payload:
            return (
                f"Protocol: {claimed_proto} (Port {dst_port}) | Control Packet",
                "Control Signal: An empty network packet used to start or maintain a connection.",
                False
            )

        if dst_port in (80, 443) and payload.startswith(b"SSH-"):
            return (
                f"PROTOCOL MASQUERADING: SSH tunnel detected on Port {dst_port} (Claimed: {claimed_proto})",
                f"Disguised Connection: An app is running a remote-control SSH tunnel disguised as normal web traffic on port {dst_port}.",
                True
            )

        real_mime = magic.from_buffer(payload[:2048], mime=True)
        if any(x in real_mime for x in ("x-dosexec", "x-executable", "x-sharedlib")):
            return (
                f"DANGER: Executable binary ({real_mime}) hidden inside {claimed_proto} stream!",
                "Hidden Program Alert: A website or app sent a raw executable program disguised as a normal file.",
                True
            )

        return (
            f"Verified {claimed_proto} | Real Content: {real_mime}",
            f"Actual File Type: This packet is carrying {real_mime} data.",
            False
        )

    def evaluate_behavior(self, src_ip: str, dst_ip: str, dst_port: int, payload: bytes, claimed_proto: str, is_outbound: bool = True):
        now = time.time()
        key = (src_ip, dst_ip, dst_port) if is_outbound else (dst_ip, src_ip, dst_port)
        stats = self.flow_stats[key]

        delta_t = (now - stats["last_seen"]) if stats["last_seen"] > 0 else 0.0
        if 0 < delta_t < 300:
            stats["intervals"].append(delta_t)
        stats["last_seen"] = now
        stats["packet_count"] += 1

        size = len(payload)
        if is_outbound:
            stats["bytes_out"] += size
        else:
            stats["bytes_in"] += size

        entropy = self.calculate_entropy(payload)
        exfil_ratio = (stats["bytes_out"] + 1) / (stats["bytes_in"] + 1)
        intervals = stats["intervals"][-10:]
        avg_interval = float(np.mean(intervals)) if intervals else 0.0
        jitter = float(np.std(intervals)) if len(intervals) > 2 else 1.0
        cv = (jitter / avg_interval) if avg_interval > 1.0 else 1.0
        uncommon_port = 0 if dst_port in (80, 443, 53) else 1

        features = [size, entropy, exfil_ratio, jitter, uncommon_port]

        if not self.is_trained:
            self.training_buffer.append(features)
            progress = len(self.training_buffer)
            if progress >= self.baseline_target:
                self.model.fit(np.array(self.training_buffer))
                self.is_trained = True
            return {
                "alert": False,
                "standard_view": f"[Learning Baseline: {progress}/{self.baseline_target}] Entropy: {entropy:.2f}/8.0 | Out/In Ratio: {exfil_ratio:.2f}",
                "easy_view": f"Learning Your Normal Traffic ({progress}/{self.baseline_target}): Watching how your apps normally behave before flagging anything unusual."
            }

        sample = np.array([features])
        prediction = self.model.predict(sample)[0]
        raw_score = float(self.model.decision_function(sample)[0])
        is_beacon = (len(intervals) >= 5 and avg_interval > 1.0 and cv < 0.15)
        is_anomaly = bool(prediction == -1) or is_beacon

        reasons_std = []
        reasons_easy = []
        if is_beacon:
            reasons_std.append(f"Periodic C2 Beacon (every {avg_interval:.1f}s, CV={cv:.2f})")
            reasons_easy.append(f"Robotic Heartbeat: This app is pinging the server like clockwork every {avg_interval:.1f} seconds")
        if exfil_ratio > 5.0:
            reasons_std.append(f"High Upload Asymmetry ({exfil_ratio:.1f}x outbound)")
            reasons_easy.append(f"Data Leak Warning: Your computer sent {exfil_ratio:.1f}x more data out than it received")
        if size > 40 and entropy > 7.3:
            reasons_std.append(f"High Shannon Entropy ({entropy:.2f}/8.0)")
            reasons_easy.append(f"Scrambled Data: This packet contains heavily randomized or encrypted content (score {entropy:.1f}/8)")
        if not reasons_std and is_anomaly:
            reasons_std.append("Multi-dimensional ML behavioral deviation")
            reasons_easy.append("Unusual Pattern: This connection is behaving differently from your normal apps")

        if is_anomaly:
            return {
                "alert": True,
                "standard_view": f"BEHAVIORAL ANOMALY (ML Score: {raw_score:.3f})\nTriggers: {'; '.join(reasons_std)}\nEntropy: {entropy:.2f} | Out/In Ratio: {exfil_ratio:.2f}",
                "easy_view": f"Suspicious Behavior Alert: {'; '.join(reasons_easy)}."
            }

        return {
            "alert": False,
            "standard_view": f"Normal Behavior (ML Score: {raw_score:.3f}) | Entropy: {entropy:.2f} | Out/In Ratio: {exfil_ratio:.2f}",
            "easy_view": "Normal Activity: This packet matches your computer's everyday traffic pattern."
        }

    def ask_local_ai(self, packet_summary: dict) -> str:
        ollama_url = "http://127.0.0.1" + ":11434/api/generate"
        prompt = f"""You are a cybersecurity tutor and SOC analyst. Analyze this captured network flow in clear, simple English and provide two short sections:
1. PLAIN ENGLISH: Explain what is happening for a beginner in 2 simple sentences.
2. SECURITY VERDICT: Explain whether this telemetry looks safe or suspicious (such as data exfiltration, C2 beacon, proxy bypass, DNS tunneling, or a disguised file) and what action to take.

Telemetry:
- Capture Layer: {packet_summary.get('source')}
- Route: {packet_summary.get('src_ip')} -> {packet_summary.get('dst_ip')}:{packet_summary.get('dst_port')}
- Protocol: {packet_summary.get('protocol')}
- Analysis Details:
{packet_summary.get('standard_view')}
"""
        try:
            res = requests.post(
                ollama_url,
                json={"model": "llama3.2", "prompt": prompt, "stream": False, "options": {"num_predict": 180}},
                timeout=180
            )
            res.raise_for_status()
            return res.json().get("response", "No response from local AI.")
        except Exception as e:
            return f"Could not connect to local Ollama AI (make sure 'ollama serve' is running on port 11434): {e}"
