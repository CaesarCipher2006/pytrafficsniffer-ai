#!/bin/bash
echo "[*] Stopping PyTrafficSniffer and MITM Proxy..."
sudo pkill -f sniffer_core.py 2>/dev/null
pkill -f mitmdump 2>/dev/null
echo "[*] Restoring normal Fedora internet proxy (mode=none)..."
gsettings set org.gnome.system.proxy mode none
echo "[*] Clearing temporary iptables OUTPUT firewall rules..."
sudo iptables -F OUTPUT 2>/dev/null
echo "[+] All services stopped and normal internet restored!"
