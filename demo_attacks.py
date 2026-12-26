import os, socket, subprocess, time

def menu():
    while True:
        print("\n=== PyTrafficSniffer AI — Hackathon Live Attack Simulator ===")
        print("1. Proxy Bypass Attack (Direct TCP Socket skipping MITM Proxy)")
        print("2. DNS Data Exfiltration Tunnel (High-entropy 70-char subdomain)")
        print("3. C2 Malware Beacon (Robotic 1.5s heartbeat with scrambled payload)")
        print("4. Protocol Masquerading (Fake SSH tunnel disguised on Port 443)")
        print("5. Exit")
        choice = input("Select attack to simulate (1-5): ").strip()
        if choice == "1":
            print("[*] Launching direct TCP connection to 93.184.216.34:443 bypassing proxy...")
            subprocess.run(["curl", "-s", "-m", "3", "https://example.com", "--noproxy", "*"])
            print("[+] Done! Check dashboard for PROXY BYPASS alert.")
        elif choice == "2":
            secret = "https://example.com"
            print(f"[*] Exfiltrating encoded data via DNS query: {secret}")
            subprocess.run(["nslookup", secret], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print("[+] Done! Check dashboard for DNS TUNNELING alert.")
        elif choice == "3":
            print("[*] Starting C2 Beacon (6 robotic pulses every 1.5s to 1.1.1.1:8443)...")
            for i in range(6):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.sendto(os.urandom(256), ("1.1.1.1", 8443))
                s.close()
                print(f"    Pulse {i+1}/6 sent")
                time.sleep(1.5)
            print("[+] Done! Check dashboard for C2 BEACON & HIGH ENTROPY alert.")
        elif choice == "4":
            print("[*] Sending SSH handshake disguised on HTTPS Port 443 to 1.1.1.1...")
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.sendto(b"SSH-2.0-OpenSSH_8.9_CovertTunnel", ("1.1.1.1", 443))
            s.close()
            print("[+] Done! Check dashboard for PROTOCOL MASQUERADING alert.")
        elif choice == "5":
            break

if __name__ == "__main__":
    menu()
