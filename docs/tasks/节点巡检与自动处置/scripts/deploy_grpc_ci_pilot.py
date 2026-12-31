#!/usr/bin/env python3
"""Deploy gRPC + custom_info_required pilot batches on Zenlayer and/or Kaopu.

Supports:
  - grpc_reality_2083 (Plan A): vless + grpc + REALITY + custom_info_required=true on :2083
  - grpc_tls_2083     (Plan B): vless + grpc + self-signed TLS + uTLS + custom_info_required=true on :2083

Never modifies protocol in-place on an active IP; always rotates to a fresh same-/24 EIP first.
With --recycle-old (for voluntary protocol switches where old IPs are clean and NOT TSPU-blocked),
the old IPs are NOT blacklisted in allocated_ips/retired_ips and are recorded in recycled_clean_*
so they remain available for future reuse while keeping audit_eips.py invariants 100% PASS.
Security: NEVER prints secrets, keys, UUIDs, EIP IDs, or service_name.
"""
import argparse
import concurrent.futures
import datetime
import json
import os
import random
import subprocess
import sys
import time
import uuid

import kaopu_common as C
from zenlayer_swap_to_b2 import (
    DE_NEIGHBOR,
    ZEN_ACTIVE_PATH,
    ZEN_STATE_DIR,
    ZecClient,
    gp_probe,
)

PROFILES = {
    "b2_grpc_2083": {
        "port": 2083,
        "mode": "vless_grpc",
        "arm": "PROD-B2-gRPC-2083",
        "style": "ZEN-FRA-B2-gRPC-2083",
        "fp": "-",
        "ci": False,
    },
    "grpc_reality_2083": {
        "port": 2083,
        "mode": "vless_grpc_reality",
        "arm": "AB-C-gRPC-Reality-2083",
        "style": "AB-C-gRPC-Reality-2083",
        "fp": "firefox",
    },
    "grpc_tls_2083": {
        "port": 2083,
        "mode": "vless_grpc_tls",
        "arm": "AB-F-gRPC-TLS-2083",
        "style": "AB-F-gRPC-TLS-2083",
        "fp": "firefox",
    },
    "ss2022_2083": {
        "port": 2083,
        "mode": "shadowsocks",
        "arm": "AB-G-SS2022-2083",
        "style": "AB-G-SS2022-2083",
        "fp": "-",
        "method": "2022-blake3-aes-256-gcm",
    },
    "hy2_8444": {
        "port": 8444,
        "mode": "hysteria2",
        "arm": "AB-H-Hy2-8444",
        "style": "AB-H-Hy2-8444",
        "fp": "-",
        "udp_only": True,
    },
    "httpupgrade_tls_2083": {
        "port": 2083,
        "mode": "vless_httpupgrade_tls",
        "arm": "AB-I-HTTPUpgrade-TLS-2083",
        "style": "AB-I-HTTPUpgrade-TLS-2083",
        "fp": "firefox",
    },
    "httpupgrade_tls_mux_2083": {
        "port": 2083,
        "mode": "vless_httpupgrade_tls",
        "arm": "AB-J-HTTPUp-Mux-2083",
        "style": "AB-J-HTTPUp-Mux-2083",
        "fp": "firefox",
    },
}


def ssh_py(ip, script, timeout=45):
    p = subprocess.run(
        [
            "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
            "-o", "ConnectTimeout=10", f"root@{ip}", "python3", "-",
        ],
        input=script, text=True, capture_output=True, timeout=timeout,
    )
    if p.returncode != 0:
        raise RuntimeError(f"SSH {ip} failed: {p.stdout.strip()} {p.stderr.strip()}")
    return p.stdout.strip()


def prep_protocol_on_host(ip, profile_key, sni, set_cloudflare_dns=False):
    prof = PROFILES[profile_key]
    port = prof["port"]
    svc = "service-" + uuid.uuid4().hex[:10]
    short_id = uuid.uuid4().hex[:16]

    script = f"""
import base64, json, os, subprocess, tempfile

PROFILE = {profile_key!r}
PORT = {port!r}
SNI = {sni!r}
SVC = {svc!r}
SHORT_ID = {short_id!r}
SET_CF_DNS = {set_cloudflare_dns!r}

subprocess.run(["systemctl", "stop", "sirius"], check=False)
subprocess.run(["systemctl", "stop", "caddy"], check=False)
subprocess.run(["systemctl", "disable", "caddy"], check=False)
if PROFILE != "hy2_8444":
    if os.path.exists("/etc/systemd/system/sirius.service.d/hy2-porthop.conf"):
        os.remove("/etc/systemd/system/sirius.service.d/hy2-porthop.conf")
        subprocess.run(["systemctl", "daemon-reload"], check=False)
    import shutil as _sh
    if _sh.which("iptables"):
        nat_out = subprocess.run(["iptables", "-t", "nat", "-S", "PREROUTING"], capture_output=True, text=True).stdout
        for _ln in nat_out.splitlines():
            if "sirius-hy2-porthop" in _ln and _ln.startswith("-A "):
                subprocess.run(["iptables", "-t", "nat", "-D"] + _ln[3:].split(), check=False)

cfg = json.load(open("/etc/sirius/config.json"))
if SET_CF_DNS:
    if "dns" in cfg:
        cfg["dns"]["final"] = "cloudflare"
    if "route" in cfg:
        cfg["route"]["default_domain_resolver"] = "cloudflare"

inb = cfg["inbounds"][0]
inb["listen_port"] = PORT
inb.pop("tls", None)
inb.pop("transport", None)
inb.pop("custom_info_required", None)
inb.pop("method", None)
inb.pop("password", None)
inb.pop("managed", None)
inb.pop("network", None)
inb.pop("multiplex", None)
inb.pop("obfs", None)
inb.pop("masquerade", None)
inb.pop("up_mbps", None)
inb.pop("down_mbps", None)
inb.pop("ignore_client_bandwidth", None)

def gen_reality_pair():
    out = subprocess.check_output(["/usr/bin/sirius", "generate", "reality-keypair"], text=True)
    priv = pub = ""
    for ln in out.splitlines():
        if ln.startswith("PrivateKey:"):
            priv = ln.split(":", 1)[1].strip()
        elif ln.startswith("PublicKey:"):
            pub = ln.split(":", 1)[1].strip()
    assert priv and pub, "failed to generate reality keypair"
    return priv, pub

def gen_selfsigned_cert(host):
    with tempfile.TemporaryDirectory() as td:
        kf = os.path.join(td, "k.pem")
        cf = os.path.join(td, "c.pem")
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", kf, "-out", cf, "-days", "3650",
            "-subj", f"/CN={{host}}",
            "-addext", f"subjectAltName=DNS:{{host}}",
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return open(cf).read(), open(kf).read()

priv = pub = cert_pem = key_pem = ss_psk = ""
vless_uuid = ""
if PROFILE in ("b2_grpc_2083", "grpc_reality_2083", "grpc_tls_2083", "httpupgrade_tls_2083", "httpupgrade_tls_mux_2083"):
    existing_users = [u for u in (inb.get("users") or []) if isinstance(u, dict) and u.get("uuid")]
    if existing_users:
        for u in existing_users:
            u.pop("flow", None)
        vless_uuid = existing_users[0]["uuid"]
        inb["users"] = existing_users
    else:
        import uuid as _u
        vless_uuid = str(_u.uuid4())
        inb["users"] = [{{"uuid": vless_uuid}}]
if PROFILE == "b2_grpc_2083":
    inb["type"] = "vless"
    inb["tag"] = "vless-in"
    inb["transport"] = {{"type": "grpc", "service_name": SVC}}
elif PROFILE == "grpc_reality_2083":
    inb["type"] = "vless"
    inb["tag"] = "vless-in"
    priv, pub = gen_reality_pair()
    inb["custom_info_required"] = True
    inb["transport"] = {{"type": "grpc", "service_name": SVC}}
    inb["tls"] = {{
        "enabled": True,
        "server_name": SNI,
        "reality": {{
            "enabled": True,
            "handshake": {{"server": SNI, "server_port": 443}},
            "private_key": priv,
            "short_id": SHORT_ID,
        }},
    }}
elif PROFILE == "grpc_tls_2083":
    inb["type"] = "vless"
    inb["tag"] = "vless-in"
    cert_pem, key_pem = gen_selfsigned_cert(SNI)
    inb["custom_info_required"] = True
    inb["transport"] = {{"type": "grpc", "service_name": SVC}}
    inb["tls"] = {{
        "enabled": True,
        "server_name": SNI,
        "certificate": cert_pem,
        "key": key_pem,
    }}
elif PROFILE in ("httpupgrade_tls_2083", "httpupgrade_tls_mux_2083"):
    inb["type"] = "vless"
    inb["tag"] = "vless-in"
    cert_pem, key_pem = gen_selfsigned_cert(SNI)
    inb["custom_info_required"] = True
    if PROFILE == "httpupgrade_tls_mux_2083":
        inb["multiplex"] = {{"enabled": True, "padding": True}}
    inb["transport"] = {{"type": "httpupgrade", "host": SNI, "path": "/api/v1"}}
    inb["tls"] = {{
        "enabled": True,
        "server_name": SNI,
        "alpn": ["http/1.1"],
        "certificate": cert_pem,
        "key": key_pem,
    }}
elif PROFILE == "ss2022_2083":
    ss_psk = base64.b64encode(os.urandom(32)).decode("ascii")
    inb.pop("users", None)
    inb.pop("destinations", None)
    inb["type"] = "shadowsocks"
    inb["tag"] = "ss-in"
    inb["method"] = "2022-blake3-aes-256-gcm"
    inb["password"] = ss_psk
    inb["custom_info_required"] = True
elif PROFILE == "hy2_8444":
    hy2_pwd = os.urandom(16).hex()
    hy2_obfs = os.urandom(16).hex()
    cert_pem, key_pem = gen_selfsigned_cert(SNI)
    inb.pop("destinations", None)
    inb["type"] = "hysteria2"
    inb["tag"] = "hy2-in"
    inb["users"] = [{{"name": "sirius", "password": hy2_pwd}}]
    inb["obfs"] = {{"type": "salamander", "password": hy2_obfs}}
    inb["masquerade"] = "https://www.bing.com"
    inb["tls"] = {{
        "enabled": True,
        "server_name": SNI,
        "alpn": ["h3"],
        "certificate": cert_pem,
        "key": key_pem,
    }}
    inb["custom_info_required"] = True
else:
    raise ValueError(f"Unsupported profile: {{PROFILE}}")

with open("/etc/sirius/config.json", "w") as f:
    json.dump(cfg, f, indent=2)
os.chmod("/etc/sirius/config.json", 0o600)

for p in ("/etc/sirius/config.outbounds.tmpl.json", "/etc/sirius/config.outbounds.json"):
    d = json.load(open(p))
    outb = d["outbounds"][0]
    orig_server = outb.get("server", "__PUBLIC_IP__")
    if PROFILE == "ss2022_2083":
        d["outbounds"][0] = {{
            "type": "shadowsocks",
            "tag": "ss-in",
            "server": orig_server,
            "server_port": PORT,
            "method": "2022-blake3-aes-256-gcm",
            "password": ss_psk,
            "custom_info_required": True,
        }}
    elif PROFILE == "hy2_8444":
        d["outbounds"][0] = {{
            "type": "hysteria2",
            "tag": "hy2-in",
            "server": orig_server,
            "server_port": PORT,
            "server_ports": ["20000:40000"],
            "hop_interval": "30s",
            "up_mbps": 50,
            "down_mbps": 200,
            "password": hy2_pwd,
            "obfs": {{"type": "salamander", "password": hy2_obfs}},
            "tls": {{
                "enabled": True,
                "server_name": SNI,
                "alpn": ["h3"],
                "insecure": True,
            }},
            "custom_info_required": True,
        }}
    else:
        outb["type"] = "vless"
        outb["tag"] = "vless-in"
        outb["server"] = orig_server
        outb["server_port"] = PORT
        if vless_uuid and not outb.get("uuid"):
            outb["uuid"] = vless_uuid
        for _k in ("flow", "custom_info_required", "tls", "transport", "method", "password", "server_ports", "hop_interval", "up_mbps", "down_mbps", "obfs", "multiplex"):
            outb.pop(_k, None)
        if PROFILE == "b2_grpc_2083":
            outb["transport"] = {{"type": "grpc", "service_name": SVC}}
        elif PROFILE == "grpc_reality_2083":
            outb["custom_info_required"] = True
            outb["transport"] = {{"type": "grpc", "service_name": SVC}}
            outb["tls"] = {{
                "enabled": True,
                "server_name": SNI,
                "utls": {{"enabled": True, "fingerprint": "firefox"}},
                "reality": {{"enabled": True, "public_key": pub, "short_id": SHORT_ID}},
            }}
        elif PROFILE == "grpc_tls_2083":
            outb["custom_info_required"] = True
            outb["transport"] = {{"type": "grpc", "service_name": SVC}}
            outb["tls"] = {{
                "enabled": True,
                "insecure": True,
                "server_name": SNI,
                "utls": {{"enabled": True, "fingerprint": "firefox"}},
            }}
        elif PROFILE in ("httpupgrade_tls_2083", "httpupgrade_tls_mux_2083"):
            outb["custom_info_required"] = True
            if PROFILE == "httpupgrade_tls_mux_2083":
                outb["multiplex"] = {{
                    "enabled": True,
                    "protocol": "h2mux",
                    "max_streams": 4,
                    "padding": True,
                }}
            outb["transport"] = {{"type": "httpupgrade", "host": SNI, "path": "/api/v1"}}
            outb["tls"] = {{
                "enabled": True,
                "insecure": True,
                "server_name": SNI,
                "alpn": ["http/1.1"],
                "utls": {{"enabled": True, "fingerprint": "firefox"}},
            }}
    with open(p, "w") as f:
        json.dump(d, f, indent=2)
    os.chmod(p, 0o600)

ck = subprocess.run(["/usr/bin/sirius", "check", "-D", "/etc/sirius", "-c", "/etc/sirius/config.json"], capture_output=True, text=True)
assert ck.returncode == 0, ck.stderr or ck.stdout
st = subprocess.run(["systemctl", "is-active", "sirius"], capture_output=True, text=True).stdout.strip()
assert st != "active", f"sirius still active: {{st}}"
print(f"PREP_OK profile={{PROFILE}} port={{PORT}} sni={{SNI}}")
"""
    return ssh_py(ip, script, timeout=45)


def start_and_verify_host(ip, port, udp_only=False):
    last_err = None
    ss_flag = "-ulnp" if udp_only else "-tlnp"
    for _ in range(15):
        try:
            return ssh_py(
                ip,
                f"""
import subprocess, time
subprocess.run(["systemctl", "start", "sirius"], check=True)
time.sleep(2)
act = subprocess.run(["systemctl", "is-active", "sirius"], capture_output=True, text=True).stdout.strip()
ss = subprocess.run(["ss", "{ss_flag}"], capture_output=True, text=True).stdout
has_port = ":{port} " in ss or ":{port}\\t" in ss or f":{port}" in ss
nat_ok = True
if {udp_only!r}:
    nat = subprocess.run(["iptables", "-t", "nat", "-S", "PREROUTING"], capture_output=True, text=True).stdout
    nat_ok = "sirius-hy2-porthop" in nat
assert act == "active" and has_port and nat_ok, f"host verify failed: act={{act}} port={port} nat_ok={{nat_ok}}"
print(f"active={{act}} listen_{port}={{has_port}} nat_porthop={{nat_ok}}")
""",
                timeout=35,
            )
        except Exception as e:
            last_err = e
            time.sleep(3)
    raise RuntimeError(f"Failed start/verify on {ip}:{port}: {last_err}")


def probe_from_de_neighbor_ports(pairs):
    script = f"""
import socket, time
for ip, port in {pairs!r}:
    t0 = time.time()
    s = socket.create_connection((ip, int(port)), timeout=5)
    ms = round((time.time() - t0) * 1000, 1)
    s.close()
    print(f"DE_NEIGHBOR_TCP_OK {{ip}}:{{port}} {{ms}}ms")
"""
    return ssh_py(DE_NEIGHBOR, script, timeout=35)


def probe_udp_porthop_from_de_neighbor(ips, hop_port=25432):
    cnt_py = """
import subprocess
out = subprocess.check_output(["iptables", "-t", "nat", "-L", "PREROUTING", "-v", "-n", "-x"], text=True)
for ln in out.splitlines():
    if "sirius-hy2-porthop" in ln:
        print(ln.split()[0])
        break
"""
    out_lines = []
    for ip in ips:
        before = ssh_py(ip, cnt_py, timeout=15)
        ssh_py(
            DE_NEIGHBOR,
            f"""
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(5):
    s.sendto(b'hy2-porthop-probe', ({ip!r}, {hop_port}))
    time.sleep(0.05)
s.close()
""",
            timeout=20,
        )
        time.sleep(0.3)
        after = ssh_py(ip, cnt_py, timeout=15)
        b_i = int(before) if before.isdigit() else -1
        a_i = int(after) if after.isdigit() else -1
        delta = (a_i - b_i) if (b_i >= 0 and a_i >= 0) else -1
        out_lines.append(f"DE_NEIGHBOR_UDP_PORTHOP {'OK' if delta > 0 else 'WARN'} {ip}:{hop_port}->8444 pkts_delta={delta} (before={before} after={after})")
    return "\n".join(out_lines)


def gp_ping_probe(ip):
    import urllib.request
    token = C.load_globalping_token()
    hdrs = {"Content-Type": "application/json", "User-Agent": "v-sdk-test-patrol/1.0"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    payload = json.dumps({
        "type": "ping",
        "target": ip,
        "measurementOptions": {"packets": 3},
        "locations": [{"country": "RU", "limit": 8}, {"country": "DE", "limit": 2}],
    }).encode()
    req = urllib.request.Request("https://api.globalping.io/v1/measurements", data=payload, headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=20) as r:
        mid = json.loads(r.read().decode())["id"]
    for _ in range(20):
        time.sleep(1.5)
        greq = urllib.request.Request(f"https://api.globalping.io/v1/measurements/{mid}", headers=hdrs)
        with urllib.request.urlopen(greq, timeout=20) as r:
            res = json.loads(r.read().decode())
        if res.get("status") == "finished":
            ru_ok = ru_tot = de_ok = de_tot = 0
            fails = []
            for item in res.get("results", []):
                cc = (item.get("probe") or {}).get("country", "")
                st = (item.get("result") or {}).get("stats") or {}
                ok = (st.get("rcv") or 0) > 0
                if cc == "RU":
                    ru_tot += 1
                    ru_ok += int(ok)
                elif cc == "DE":
                    de_tot += 1
                    de_ok += int(ok)
                if not ok:
                    fails.append(f"{cc}:{(item.get('probe') or {}).get('city','?')}")
            return f"GP ICMP {ip} -> RU={ru_ok}/{ru_tot}, DE={de_ok}/{de_tot}, fails={fails}"
    return f"GP ICMP {ip} -> TIMEOUT"


def wait_bi_geoip_ru_multi(expected):
    """expected: list of (ip, port, profile_key)"""
    ips = [x[0] for x in expected]
    exp_port = {ip: str(port) for ip, port, _ in expected}
    exp_mode = {ip: PROFILES[pk]["mode"] for ip, _, pk in expected}
    exp_ci = {ip: ("true" if PROFILES[pk].get("ci", True) else "false") for ip, _, pk in expected}
    ip_list = ",".join(f"'{x}'" for x in ips)

    for attempt in range(24):
        out = C.run_bastion_bi_script(f"""
rows = q("SELECT server, port, status, health, delivery_mode, COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config,'$.custom_info_required')),'false'), country_code, city_name FROM nodes WHERE server IN ({ip_list}) AND status=10")
for r in rows:
    print("\\t".join(r))
""", timeout=30)
        ok_ips = set()
        for ln in out.splitlines():
            parts = ln.split("\t")
            if len(parts) >= 8 and parts[2] == "10" and parts[3] == "10":
                ip = parts[0]
                if ip in exp_port and parts[1] == exp_port[ip] and parts[4] == exp_mode[ip] and parts[5] == exp_ci[ip]:
                    ok_ips.add(ip)
        if len(ok_ips) == len(ips):
            print(f"BI_REGISTERED_OK: {len(ok_ips)}/{len(ips)}", flush=True)
            break
        if attempt % 4 == 0:
            print(f"  waiting BI registration: {len(ok_ips)}/{len(ips)}...", flush=True)
        time.sleep(5)
    else:
        print(f"BI_REGISTERED_PARTIAL: {len(ok_ips)}/{len(ips)}", flush=True)

    C.run_bastion_bi_script(f"""
q_raw("UPDATE nodes SET country_code='DE', country_name='Germany', region_name='Hesse', city_name='Frankfurt', latitude=50.110924, longitude=8.682127, name=CONCAT('DE', SUBSTRING(name, 3)) WHERE server IN ({ip_list}) AND status=10 AND (country_code!='DE' OR city_name!='Frankfurt')")
print("GEOIP_UPDATE_DONE")
""", timeout=30)

    print("Waiting 65s for next BI heartbeat to verify GeoIP non-rebound & RU delivery assignments...", flush=True)
    time.sleep(65)

    return C.run_bastion_bi_script(f"""
nodes_rows = q("SELECT server, port, status, health, delivery_mode, COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config,'$.custom_info_required')),'false'), COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config,'$.tls.reality.enabled')),'false'), country_code, city_name, COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config,'$.tls.server_name')),'-'), conns_num FROM nodes WHERE server IN ({ip_list}) AND status=10 ORDER BY server")
ru_rows = q("SELECT server, country_key, delivery_mode, COALESCE(tls_server_name,'-') FROM node_delivery_assignments WHERE server IN ({ip_list}) AND country_key='RU' ORDER BY server")
print(f"=== BI_NODES ({{len(nodes_rows)}}/{len(ips)}) ===")
for r in nodes_rows:
    print("\\t".join(r))
print(f"=== BI_RU_ASSIGNMENTS ({{len(ru_rows)}}/{len(ips)}) ===")
for r in ru_rows:
    print("\\t".join(r))
""", timeout=30)


def fetch_ru_conflicting_ips(prefixes, target_mode):
    """Return IPs in prefixes that already have a permanent RU assignment with a different delivery_mode."""
    if not prefixes:
        return set()
    likes = " OR ".join(f"server LIKE '{p}.%'" for p in sorted(set(prefixes)))
    out = C.run_bastion_bi_script(f"""
rows = q("SELECT server, delivery_mode FROM node_delivery_assignments WHERE country_key='RU' AND ({likes})")
for r in rows:
    print("\\t".join(r))
""", timeout=30)
    conflicts = set()
    for ln in out.splitlines():
        parts = ln.split("\t")
        if len(parts) >= 2 and parts[1] != target_mode:
            conflicts.add(parts[0].strip())
    return conflicts


def parse_targets(raw):
    out = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        parts = item.split(":")
        if len(parts) != 3:
            raise ValueError(f"Invalid target spec (need ip:profile:sni): {item}")
        ip, prof, sni = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if prof not in PROFILES:
            raise ValueError(f"Unknown profile {prof}; valid: {list(PROFILES.keys())}")
        out.append((ip, prof, sni))
    return out


def deploy_zenlayer(targets, recycle_old=True, dry_run=False):
    with open(ZEN_ACTIVE_PATH, "r", encoding="utf-8") as f:
        active_doc = json.load(f)
    by_ip = {n["ip"]: n for n in active_doc["nodes"]}

    zec = ZecClient()
    reg_cache = {}
    pool_cache = {}
    chosen_ips = set()
    batch_old_ips = {ip for ip, _, _ in targets}
    plan = []

    inst_ids = [by_ip[ip]["instance_id"] for ip, _, _ in targets]
    inst_resp = zec.call("DescribeInstances", {"instanceIds": inst_ids})["response"]["dataSet"]
    inst_map = {d["instanceId"]: d for d in inst_resp}

    prefixes = {".".join(ip.split(".")[:3]) for ip, _, _ in targets}
    modes = {PROFILES[pk]["mode"] for _, pk, _ in targets}
    ru_conflict_by_mode = {m: fetch_ru_conflicting_ips(prefixes, m) for m in modes}
    for m, s in ru_conflict_by_mode.items():
        if s:
            print(f"  [RU assignment guard] avoiding {len(s)} IPs with conflicting RU delivery_mode != {m}", flush=True)

    for old_ip, prof_key, sni in targets:
        node = by_ip[old_ip]
        prof = PROFILES[prof_key]
        a, b, c, _ = old_ip.split(".")
        reg_path = os.path.join(ZEN_STATE_DIR, f"allocated_{a}_{b}_{c}.json")
        if reg_path not in reg_cache:
            with open(reg_path, "r", encoding="utf-8") as f:
                reg_cache[reg_path] = json.load(f)
            pool_cache[reg_path] = zec.list_cidr_eips(reg_cache[reg_path]["cidr_id"])

        reg = reg_cache[reg_path]
        used = set(reg["allocated_ips"]) | chosen_ips | batch_old_ips | ru_conflict_by_mode.get(prof["mode"], set())
        old_eip = None
        cands = []
        for e in pool_cache[reg_path]:
            addrs = e.get("publicIpAddresses") or []
            if not addrs:
                continue
            eip_ip = addrs[0]
            if eip_ip == old_ip:
                old_eip = e
            elif e.get("status") == "UNBIND" and eip_ip not in used:
                oct4 = int(eip_ip.split(".")[-1])
                if 4 <= oct4 <= 253:
                    cands.append((eip_ip, e))
        assert old_eip and cands, f"Missing old_eip or fresh cands for {old_ip}"
        rng = random.SystemRandom()
        new_ip, new_eip = rng.choice(cands)
        chosen_ips.add(new_ip)
        d = inst_map[node["instance_id"]]
        nic = d["nics"][0]
        plan.append({
            "node": node,
            "name": node["name"],
            "instance_id": node["instance_id"],
            "reg_path": reg_path,
            "old_ip": old_ip,
            "old_eip_id": old_eip["eipId"],
            "new_ip": new_ip,
            "new_eip_id": new_eip["eipId"],
            "nic_id": nic["nicId"],
            "lan_ip": nic["primaryIpv4"],
            "profile": prof_key,
            "sni": sni,
            "port": prof["port"],
            "mode": prof["mode"],
            "arm": prof["arm"],
            "style": prof["style"],
        })

    print(f"=== ZENLAYER GRPC+CI PILOT PLAN ({len(plan)} VMs, recycle_old={recycle_old}) ===", flush=True)
    for p in plan:
        print(f"  {p['name']:20s}: {p['old_ip']:15s} -> {p['new_ip']:15s}:{p['port']:<4d} [{p['arm']}] sni={p['sni']}", flush=True)
    if dry_run:
        return

    print("=== ZEN STEP 1: PREP PROTOCOL & STOP SIRIUS ===", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(plan)) as ex:
        futs = {ex.submit(prep_protocol_on_host, p["old_ip"], p["profile"], p["sni"], True): p for p in plan}
        for fut in concurrent.futures.as_completed(futs):
            p = futs[fut]
            print(f"  {p['name']} ({p['old_ip']}): {fut.result()}", flush=True)

    print("=== ZEN STEP 2: UNASSOCIATE OLD EIPS ===", flush=True)
    old_ids = [p["old_eip_id"] for p in plan]
    for i in range(0, len(old_ids), 10):
        zec.call("UnassociateEipAddress", {"eipIds": old_ids[i:i + 10]})
        if i + 10 < len(old_ids):
            time.sleep(0.5)
    for _ in range(30):
        time.sleep(2)
        ds = zec.call("DescribeEips", {"eipIds": old_ids})["response"].get("dataSet", [])
        if len(ds) == len(old_ids) and all(e["status"] == "UNBIND" for e in ds):
            print("  ALL_UNBIND_OK", flush=True)
            break
    else:
        raise RuntimeError("Timeout waiting UNBIND on Zenlayer")

    print("=== ZEN STEP 3: ASSOCIATE NEW EIPS ===", flush=True)
    for p in plan:
        zec.call("AssociateEipAddress", {
            "nicId": p["nic_id"],
            "lanIp": p["lan_ip"],
            "eipIds": [p["new_eip_id"]],
            "bindType": "FullNat",
        })
        time.sleep(0.5)
    new_ids = [p["new_eip_id"] for p in plan]
    for _ in range(30):
        time.sleep(2)
        ds = zec.call("DescribeEips", {"eipIds": new_ids})["response"].get("dataSet", [])
        if len(ds) == len(new_ids) and all(e["status"] in ("ASSOCIATE", "BINDED", "BOUND", "ASSOCIATED") for e in ds):
            print("  ALL_ASSOCIATE_OK", flush=True)
            break
    else:
        raise RuntimeError("Timeout waiting ASSOCIATE on Zenlayer")

    print("=== ZEN STEP 4: UPDATE REGISTRIES (RECYCLING CLEAN OLD IPS) ===", flush=True)
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S CST")
    by_old = {p["old_ip"]: p for p in plan}
    for reg_path, reg in reg_cache.items():
        recycled = reg.setdefault("recycled_clean_ips", [])
        for p in plan:
            if p["reg_path"] != reg_path:
                continue
            old_ip, new_ip = p["old_ip"], p["new_ip"]
            if new_ip not in reg["allocated_ips"]:
                reg["allocated_ips"].append(new_ip)
            reg["active_ips"] = [x for x in reg["active_ips"] if x != old_ip]
            if new_ip not in reg["active_ips"]:
                reg["active_ips"].append(new_ip)
            if recycle_old:
                reg["allocated_ips"] = [x for x in reg["allocated_ips"] if x != old_ip]
                reg["retired_ips"] = [x for x in reg["retired_ips"] if x != old_ip]
                recycled.append({
                    "ip": old_ip,
                    "recycled_at": now_str,
                    "reason": f"voluntary_proto_switch_to_{p['profile']}",
                    "replaced_by": new_ip,
                })
            else:
                if old_ip not in reg["retired_ips"]:
                    reg["retired_ips"].append(old_ip)
            for n in reg["active_nodes"]:
                if n["ip"] == old_ip:
                    n["ip"] = new_ip
                    n["port"] = p["port"]
                    n["mode"] = p["mode"]
                    n["arm"] = p["arm"]
                    n["style"] = p["style"]
                    n["sni"] = p["sni"]
        reg["allocated_ips"] = sorted(reg["allocated_ips"], key=C.ip_sort_key)
        reg["active_ips"] = sorted(reg["active_ips"], key=C.ip_sort_key)
        reg["retired_ips"] = sorted(reg["retired_ips"], key=C.ip_sort_key)
        reg["allocated_count"] = len(reg["allocated_ips"])
        reg["active_count"] = len(reg["active_ips"])
        reg["retired_count"] = len(reg["retired_ips"])
        reg["remaining_count"] = 254 - reg["allocated_count"]
        reg["updated_at"] = now_str
        C.atomic_write_json(reg_path, reg)
        print(
            f"  UPDATED {os.path.basename(reg_path)}: active={reg['active_count']} "
            f"retired={reg['retired_count']} recycled={len(recycled)} rem={reg['remaining_count']}",
            flush=True,
        )

    for n in active_doc["nodes"]:
        if n["ip"] in by_old:
            p = by_old[n["ip"]]
            n["ip"] = p["new_ip"]
            n["port"] = p["port"]
            n["mode"] = p["mode"]
            n["arm"] = p["arm"]
            n["style"] = p["style"]
            n["sni"] = p["sni"]
    active_doc["updated_at"] = now_str
    C.atomic_write_json(ZEN_ACTIVE_PATH, active_doc)
    print("  UPDATED active_zenlayer_20.json", flush=True)

    print("=== ZEN STEP 5: START & 5-POINT ACCEPTANCE ===", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(plan)) as ex:
        futs = {ex.submit(start_and_verify_host, p["new_ip"], p["port"], PROFILES[p["profile"]].get("udp_only", False)): p for p in plan}
        for fut in concurrent.futures.as_completed(futs):
            p = futs[fut]
            print(f"  HOST_OK {p['name']} ({p['new_ip']}:{p['port']}): {fut.result()}", flush=True)

    tcp_pairs = [(p["new_ip"], p["port"]) for p in plan if not PROFILES[p["profile"]].get("udp_only")]
    udp_ips = [p["new_ip"] for p in plan if PROFILES[p["profile"]].get("udp_only")]
    if tcp_pairs:
        print(probe_from_de_neighbor_ports(tcp_pairs), flush=True)
    if udp_ips:
        print(probe_udp_porthop_from_de_neighbor(udp_ips), flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(plan))) as ex:
        futs = [ex.submit(gp_probe, ip, port) for ip, port in tcp_pairs] + [ex.submit(gp_ping_probe, ip) for ip in udp_ips]
        for fut in futs:
            print(" ", fut.result(), flush=True)

    bi_out = wait_bi_geoip_ru_multi([(p["new_ip"], p["port"], p["profile"]) for p in plan])
    print(bi_out, flush=True)

    # Sync actual BI delivery_mode back into active_zenlayer_20.json if Plan B differs
    actual_modes = {}
    for ln in bi_out.splitlines():
        parts = ln.split("\t")
        if len(parts) >= 11 and parts[2] == "10":
            actual_modes[parts[0]] = parts[4]
    if actual_modes:
        changed_m = False
        for n in active_doc["nodes"]:
            if n["ip"] in actual_modes and n.get("mode") != actual_modes[n["ip"]]:
                n["mode"] = actual_modes[n["ip"]]
                changed_m = True
        if changed_m:
            C.atomic_write_json(ZEN_ACTIVE_PATH, active_doc)
            print("  SYNCED actual BI delivery_mode into active_zenlayer_20.json", flush=True)

    print("=== ZENLAYER GRPC+CI PILOT COMPLETE ===", flush=True)


def deploy_kaopu(targets, batch_label="b103-grpc-ci-pilot", recycle_old=True, dry_run=False):
    ps = subprocess.run("ps aux | grep -E 'swap_eip|prep_upgrade' | grep -v grep", shell=True, capture_output=True, text=True)
    if ps.stdout.strip():
        raise RuntimeError(f"Concurrent swap process detected:\n{ps.stdout}")

    print(f"=== KAOPU GRPC+CI PILOT PLAN ({len(targets)} VMs, label={batch_label}, recycle_old={recycle_old}) ===", flush=True)
    for old_ip, prof_key, sni in targets:
        prof = PROFILES[prof_key]
        print(f"  {old_ip:15s} -> fresh same-/24 EIP :{prof['port']:<4d} [{prof['arm']}] sni={sni}", flush=True)
    if dry_run:
        return

    print("=== KAOPU STEP 1: PREP PROTOCOL & STOP SIRIUS ===", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as ex:
        futs = {ex.submit(prep_protocol_on_host, ip, prof_key, sni, False): (ip, prof_key, sni) for ip, prof_key, sni in targets}
        for fut in concurrent.futures.as_completed(futs):
            ip, prof_key, sni = futs[fut]
            print(f"  {ip}: {fut.result()}", flush=True)

    print("=== KAOPU STEP 2: UPDATE PRE-SWAP METADATA IN REGISTRY ===", flush=True)
    target_map = {ip: (pk, PROFILES[pk], sni) for ip, pk, sni in targets}
    touched_files = []
    for fn in ("allocated_79_183_217.json", "allocated_109_64_216.json"):
        path = os.path.join(C.STATE_DIR, fn)
        with open(path, "r", encoding="utf-8") as f:
            reg = json.load(f)
        changed = False
        for a in reg["active_allocations"]:
            if a["ip"] in target_map:
                pk, prof, sni = target_map[a["ip"]]
                a["port"] = prof["port"]
                a["style"] = f"{a['ip'].split('.')[0]}-B2-gRPC-{prof['port']}" if pk == "b2_grpc_2083" else prof["style"]
                a["fp"] = prof["fp"]
                a["sni"] = sni
                changed = True
        if changed:
            C.atomic_write_json(path, reg)
            touched_files.append(fn)
            print(f"  PRE-UPDATED {fn}", flush=True)

    print("=== KAOPU STEP 3: RUN swap_eip_keep_config.py (SERIAL) ===", flush=True)
    prefixes = {".".join(ip.split(".")[:3]) for ip, _, _ in targets}
    avoid_set = set()
    for _, pk, _ in targets:
        avoid_set |= fetch_ru_conflicting_ips(prefixes, PROFILES[pk]["mode"])
    if avoid_set:
        print(f"  [RU assignment guard] avoiding {len(avoid_set)} IPs with conflicting RU delivery_mode", flush=True)
    swap_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "swap_eip_keep_config.py")
    swap_reason = (
        "Switch AB pilot back to mainline B2 (vless_grpc:2083)"
        if all(pk == "b2_grpc_2083" for _, pk, _ in targets)
        else "Deploy gRPC+custom_info_required pilot (Plan A REALITY + Plan B TLS)"
    )
    cmd = [
        sys.executable, swap_script,
        "--label", batch_label,
        "--reason", swap_reason,
        "--skip-pre",
    ]
    if avoid_set:
        cmd.extend(["--avoid-ips", ",".join(sorted(avoid_set, key=C.ip_sort_key))])
    cmd.extend(["--ips", *[ip for ip, _, _ in targets]])
    proc = subprocess.run(cmd, text=True, capture_output=True)
    print(proc.stdout, flush=True)
    if proc.stderr:
        print("STDERR:", proc.stderr, flush=True)
    if proc.returncode != 0:
        raise RuntimeError(f"swap_eip_keep_config.py failed rc={proc.returncode}")

    old_to_new = {}
    for ln in proc.stdout.splitlines():
        if " READY " in ln and " -> " in ln:
            part = ln.split(" READY ", 1)[1]
            old_ip = part.split(" -> ", 1)[0].strip()
            new_ip = part.split(" -> ", 1)[1].split(":", 1)[0].strip()
            old_to_new[old_ip] = new_ip

    if recycle_old:
        print("=== KAOPU STEP 3B: RECYCLE CLEAN OLD IPS BACK TO REUSABLE POOL ===", flush=True)
        old_set = {ip for ip, _, _ in targets}
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S CST")
        for fn in touched_files:
            path = os.path.join(C.STATE_DIR, fn)
            with open(path, "r", encoding="utf-8") as f:
                reg = json.load(f)
            moved_batches = []
            kept_batches = []
            recycled_ips_here = []
            for bx in reg.get("retired_batches", []):
                bx_ips = bx.get("ips") or bx.get("retired_ips") or []
                if bx.get("label") == batch_label or (bx_ips and set(bx_ips).issubset(old_set)):
                    moved_batches.append(bx)
                    recycled_ips_here.extend(bx_ips)
                else:
                    kept_batches.append(bx)
            if moved_batches:
                reg["retired_batches"] = kept_batches
                rec_list = reg.setdefault("recycled_clean_batches", [])
                for bx in moved_batches:
                    bx_copy = dict(bx)
                    bx_copy["recycled_at"] = now_str
                    bx_copy["note"] = "Clean voluntary protocol-switch IPs; NOT TSPU-blocked, reusable."
                    rec_list.append(bx_copy)
                act_ips = {a["ip"] for a in reg.get("active_allocations", [])}
                ret_ips = {
                    ip
                    for bx in kept_batches
                    for ip in (bx.get("ips") or bx.get("retired_ips") or [])
                }
                reg["allocated_ips"] = sorted(act_ips | ret_ips, key=C.ip_sort_key)
                reg["allocated_count"] = len(reg["allocated_ips"])
                reg["active_count"] = len(act_ips)
                reg["retired_count"] = len(ret_ips)
                reg["updated_at"] = now_str
                C.atomic_write_json(path, reg)
                print(
                    f"  RECYCLED {len(recycled_ips_here)} clean IPs in {fn}: "
                    f"allocated={reg['allocated_count']} active={reg['active_count']} retired={reg['retired_count']}",
                    flush=True,
                )

    expected = []
    tcp_pairs = []
    udp_ips = []
    for old_ip, prof_key, sni in targets:
        new_ip = old_to_new.get(old_ip)
        if not new_ip:
            raise RuntimeError(f"Missing new IP mapping for {old_ip}")
        prof = PROFILES[prof_key]
        expected.append((new_ip, prof["port"], prof_key))
        if prof.get("udp_only"):
            udp_ips.append(new_ip)
        else:
            tcp_pairs.append((new_ip, prof["port"]))

    print("=== KAOPU STEP 4: DE NEIGHBOR + GLOBALPING + BI 65s NON-REBOUND ===", flush=True)
    if tcp_pairs:
        print(probe_from_de_neighbor_ports(tcp_pairs), flush=True)
    if udp_ips:
        print(probe_udp_porthop_from_de_neighbor(udp_ips), flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, max(1, len(tcp_pairs) + len(udp_ips)))) as ex:
        futs = [ex.submit(gp_probe, ip, port) for ip, port in tcp_pairs] + [ex.submit(gp_ping_probe, ip) for ip in udp_ips]
        for fut in futs:
            print(" ", fut.result(), flush=True)

    print(wait_bi_geoip_ru_multi(expected), flush=True)

    print("=== KAOPU STEP 5: FINAL EIP AUDIT ===", flush=True)
    audit_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit_eips.py")
    ap = subprocess.run([sys.executable, audit_script], text=True, capture_output=True)
    print(ap.stdout, flush=True)
    if ap.returncode != 0 or "AUDIT_RESULT: PASS" not in ap.stdout:
        raise RuntimeError(f"audit_eips.py failed: {ap.stdout} {ap.stderr}")
    print("=== KAOPU GRPC+CI PILOT COMPLETE ===", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cloud", choices=["zenlayer", "kaopu"], required=True)
    ap.add_argument("--targets", required=True, help="Comma-separated ip:profile:sni entries")
    ap.add_argument("--label", default="b103-grpc-ci-pilot")
    ap.add_argument("--no-recycle", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    targets = parse_targets(args.targets)
    if args.cloud == "zenlayer":
        deploy_zenlayer(targets, recycle_old=not args.no_recycle, dry_run=args.dry_run)
    else:
        deploy_kaopu(targets, batch_label=args.label, recycle_old=not args.no_recycle, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
