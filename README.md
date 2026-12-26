# PyTrafficSniffer AI

**Dual-Layer Network Analyzer, Zero-Signature Behavioral ML Detector, Active IPS & Offline Local AI SOC Analyst**

## Key Features
- **Dual-Layer Inspection:** Combines raw wire packet capture (`Scapy`) with transparent HTTPS decryption (`mitmproxy`).
- **Proxy Evasion Detection:** Detects direct TCP sockets and UDP/QUIC (HTTP/3) streams bypassing the local proxy.
- **Process-to-Packet Attribution:** Maps live network flows to exact Linux app names and PIDs (`psutil`).
- **Zero-Signature Behavioral ML:** Uses `IsolationForest`, Shannon entropy, upload/download asymmetry, and C2 beacon jitter analysis.
- **Deep Packet & Magic-Byte Inspection:** Flags disguised executables (`libmagic`), SSH-over-443 masquerading, ARP spoofing, and DNS tunneling.
- **Active IPS Containment:** One-click destination IP firewall blocking (`iptables`) and malicious process termination.
- **Offline Local AI Analyst:** Powered by local Ollama (`llama3.2`) for beginner-friendly and SOC-level triage with zero cloud data leakage.
- **Persistent SQLite Threat Vault:** Logs alerts across reboots with CSV forensic report export.

## Quick Start (Linux)
```bash
git clone https://github.com pytrafficsniffer-ai
chmod +x install.sh && ./install.sh
./start.sh
```
Open `http://127.0.0.1:8000` in your browser. Run `python3 demo_attacks.py` in a second terminal to simulate live attacks.
