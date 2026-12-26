#!/bin/bash
cd /home/shriyakhanna/pytrafficsniffer
echo "[*] Starting Ollama AI service..."
pgrep -x ollama >/dev/null || ollama serve >/dev/null 2>&1 &
sleep 1
echo "[*] Enabling Fedora manual proxy (127.0.0.1:8080)..."
gsettings set org.gnome.system.proxy mode manual
gsettings set org.gnome.system.proxy.http host 127.0.0.1
gsettings set org.gnome.system.proxy.http port 8080
gsettings set org.gnome.system.proxy.https host 127.0.0.1
gsettings set org.gnome.system.proxy.https port 8080
echo "[*] Starting Layer 2 MITM Proxy in background..."
./venv/bin/mitmdump -s proxy_addon.py --listen-port 8080 >/dev/null 2>&1 &
sleep 2
echo "[*] Opening Dashboard in Firefox..."
(sleep 2 && firefox http://127.0.0.1:8000 >/dev/null 2>&1) &
echo "[*] Starting Layer 1 Wire Sniffer & SOC Server (Press Ctrl+C to stop)..."
sudo ./venv/bin/python sniffer_core.py
