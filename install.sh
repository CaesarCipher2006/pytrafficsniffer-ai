#!/bin/bash
set -e
echo "=== PyTrafficSniffer AI — Universal Linux Installer ==="
if command -v dnf >/dev/null; then
    sudo dnf install -y python3 python3-pip file-libs libpcap iptables
elif command -v apt-get >/dev/null; then
    sudo apt-get update && sudo apt-get install -y python3 python3-pip python3-venv libmagic1 libpcap-dev iptables
elif command -v pacman >/dev/null; then
    sudo pacman -Sy --noconfirm python python-pip file libpcap iptables
fi
python3 -m venv venv
./venv/bin/pip install --upgrade pip
./venv/bin/pip install -r requirements.txt
if ! command -v ollama >/dev/null; then
    echo "[*] Installing Ollama for Local AI SOC Analyst..."
    curl -fsSL https://ollama.com | sh
fi
pgrep -x ollama >/dev/null || ollama serve >/dev/null 2>&1 &
sleep 2
ollama pull llama3.2
chmod +x start.sh stop.sh
echo "[+] Installation complete! Run ./start.sh to launch."
