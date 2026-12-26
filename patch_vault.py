import os

# 1. Wire db_vault into sniffer_core.py
core_path = os.path.expanduser("~/pytrafficsniffer/sniffer_core.py")
core = open(core_path).read()

if "import db_vault" not in core:
    core = "import db_vault\n" + core
    core = core.replace("app = FastAPI()", "app = FastAPI()\napp.include_router(db_vault.router)")
    core = core.replace(
        "await packet_queue.put(data)",
        "if data.get('alert'): db_vault.log_event('ALERT', data.get('source','MITM'), data.get('app_name',''), data.get('src_ip',''), data.get('dst_ip',''), data.get('dst_port',0), data.get('protocol','HTTPS'), data.get('summary',''), data.get('standard_view',''))\n    await packet_queue.put(data)"
    )
    core = core.replace(
        "loop.call_soon_threadsafe(packet_queue.put_nowait, event)",
        "if is_alert: db_vault.log_event('ALERT', 'WIRE_SNIFFER', app_name, src_ip, dst_ip, dst_port, proto, event['summary'], event['standard_view'])\n    loop.call_soon_threadsafe(packet_queue.put_nowait, event)"
    )
    core = core.replace(
        "blocked_ips.add(target_ip)",
        "blocked_ips.add(target_ip)\n        db_vault.log_event('IPS_BLOCK_IP', 'FIREWALL', data.get('app_name',''), data.get('src_ip',''), target_ip, 0, '', f'Blocked {target_ip}', 'Dropped via iptables')"
    )
    open(core_path, "w").write(core)

# 2. Add Saved Threat Vault button + viewer to index.html
html_path = os.path.expanduser("~/pytrafficsniffer/index.html")
html = open(html_path).read()

if "/vault" not in html:
    btn = '<button style="background:#0284c7" onclick="window.open(\'/vault\',\'_blank\')">Saved Threat Vault</button><button style="background:#059669" onclick="window.location.href=\'/export_csv\'">Export CSV</button>'
    html = html.replace('<button class="retrain-btn"', btn + '<button class="retrain-btn"')
    open(html_path, "w").write(html)

print("PATCH APPLIED SUCCESSFULLY!")
