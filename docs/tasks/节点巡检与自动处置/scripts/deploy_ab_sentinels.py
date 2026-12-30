#!/usr/bin/env python3
"""Deploy symmetric Dual-Cloud A/B protocol sentinel nodes (always swapping to fresh unused IPs!).

Supported protocol profiles (verified against live BI schemas & sirius v1.0.44):
  - grpc_8443         : vless_grpc on :8443           (arm: AB-B-gRPC-8443)
  - grpc_reality_2083 : vless_grpc_reality on :2083   (arm: AB-C-gRPC-Reality-2083)
  - vision_443        : vless_reality_vision on :443  (arm: AB-D-Vision-443)
  - ws_tls_2443       : vless_ws_tls on :2443         (arm: AB-E-WS-TLS-2443)

Never modifies protocol in-place on an active IP; always rotates to a fresh same-/24 EIP first.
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
    "grpc_8443": {
        "port": 8443,
        "mode": "vless_grpc",
        "arm": "AB-B-gRPC-8443",
        "style": "AB-B-gRPC-8443",
        "fp": "-",
    },
    "grpc_reality_2083": {
        "port": 2083,
        "mode": "vless_grpc_reality",
        "arm": "AB-C-gRPC-Reality-2083",
        "style": "AB-C-gRPC-Reality-2083",
        "fp": "firefox",
    },
    "vision_443": {
        "port": 443,
        "mode": "vless_reality_vision",
        "arm": "AB-D-Vision-443",
        "style": "AB-D-Vision-443",
        "fp": "firefox",
    },
    "ws_tls_2443": {
        "port": 2443,
        "mode": "vless_ws_tls",
        "arm": "AB-E-WS-TLS-2443",
        "style": "AB-E-WS-TLS-2443",
        "fp": "firefox",
    },
}

ZEN_TARGETS = [
    ("79.183.123.212", "grpc_reality_2083", "www.mercedes-benz.com"),
    ("109.64.155.210", "grpc_reality_2083", "www.dhl.com"),
    ("79.183.123.233", "vision_443", "www.teamviewer.com"),
    ("109.64.155.234", "vision_443", "www.mercedes-benz.com"),
    ("79.183.123.250", "ws_tls_2443", "www.mercedes-benz.com"),
    ("109.64.155.251", "ws_tls_2443", "www.volkswagen.com"),
]

KAOPU_TARGETS = [
    ("79.183.217.116", "grpc_8443", "-"),
    ("109.64.216.125", "grpc_8443", "-"),
    ("79.183.217.152", "grpc_reality_2083", "www.mercedes-benz.com"),
    ("109.64.216.32", "grpc_reality_2083", "www.dhl.com"),
    ("79.183.217.223", "vision_443", "www.teamviewer.com"),
    ("109.64.216.80", "vision_443", "www.mercedes-benz.com"),
    ("79.183.217.253", "ws_tls_2443", "www.mercedes-benz.com"),
    ("109.64.216.102", "ws_tls_2443", "www.volkswagen.com"),
]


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
    ws_path = "/" + uuid.uuid4().hex + uuid.uuid4().hex[:4]
    short_id = uuid.uuid4().hex[:16]

    script = f"""
import json, os, subprocess, tempfile

PROFILE = {profile_key!r}
PORT = {port!r}
SNI = {sni!r}
SVC = {svc!r}
WS_PATH = {ws_path!r}
SHORT_ID = {short_id!r}
SET_CF_DNS = {set_cloudflare_dns!r}

subprocess.run(["systemctl", "stop", "sirius"], check=False)
subprocess.run(["systemctl", "stop", "caddy"], check=False)
subprocess.run(["systemctl", "disable", "caddy"], check=False)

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
for u in inb.get("users", []):
    u.pop("flow", None)

outb_files = ("/etc/sirius/config.outbounds.tmpl.json", "/etc/sirius/config.outbounds.json")

def gen_reality_pair():
    out = subprocess.check_output(["/usr/bin/sirius", "generate", "reality-keypair"], text=True)
    priv = pub = ""
    for ln in out.splitlines():
        if ln.startswith("PrivateKey:"):
            priv = ln.split(":", 1)[1].strip()
        elif ln.startswith("PublicKey:"):
            pub = ln.split(":", 1)[1].strip()
    assert priv and pub, f"failed to generate reality keypair: {{out}}"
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

priv = pub = cert_pem = key_pem = ""
if PROFILE in ("grpc_reality_2083", "vision_443"):
    priv, pub = gen_reality_pair()
elif PROFILE == "ws_tls_2443":
    cert_pem, key_pem = gen_selfsigned_cert(SNI)

if PROFILE == "grpc_8443":
    inb["tag"] = "vless-in"
    inb["transport"] = {{"type": "grpc", "service_name": SVC}}
elif PROFILE == "grpc_reality_2083":
    inb["tag"] = "vless-in"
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
elif PROFILE == "vision_443":
    inb["tag"] = "vless-in"
    inb["custom_info_required"] = True
    for u in inb.get("users", []):
        u["flow"] = "xtls-rprx-vision"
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
elif PROFILE == "ws_tls_2443":
    inb["tag"] = "vless-ws-in"
    inb["custom_info_required"] = True
    inb["tls"] = {{
        "enabled": True,
        "server_name": SNI,
        "certificate": cert_pem,
        "key": key_pem,
    }}
    inb["transport"] = {{"type": "ws", "path": WS_PATH}}

with open("/etc/sirius/config.json", "w") as f:
    json.dump(cfg, f, indent=2)
os.chmod("/etc/sirius/config.json", 0o600)

for p in outb_files:
    d = json.load(open(p))
    outb = d["outbounds"][0]
    outb["server_port"] = PORT
    outb.pop("flow", None)
    outb.pop("custom_info_required", None)
    outb.pop("tls", None)
    outb.pop("transport", None)
    if PROFILE == "grpc_8443":
        outb["tag"] = "vless-in"
        outb["transport"] = {{"type": "grpc", "service_name": SVC}}
    elif PROFILE == "grpc_reality_2083":
        outb["tag"] = "vless-in"
        outb["custom_info_required"] = True
        outb["transport"] = {{"type": "grpc", "service_name": SVC}}
        outb["tls"] = {{
            "enabled": True,
            "server_name": SNI,
            "utls": {{"enabled": True, "fingerprint": "firefox"}},
            "reality": {{"enabled": True, "public_key": pub, "short_id": SHORT_ID}},
        }}
    elif PROFILE == "vision_443":
        outb["tag"] = "vless-in"
        outb["custom_info_required"] = True
        outb["flow"] = "xtls-rprx-vision"
        outb["tls"] = {{
            "enabled": True,
            "server_name": SNI,
            "utls": {{"enabled": True, "fingerprint": "firefox"}},
            "reality": {{"enabled": True, "public_key": pub, "short_id": SHORT_ID}},
        }}
    elif PROFILE == "ws_tls_2443":
        outb["tag"] = "vless-ws-in"
        outb["custom_info_required"] = True
        outb["tls"] = {{
            "enabled": True,
            "insecure": True,
            "server_name": SNI,
            "utls": {{"enabled": True, "fingerprint": "firefox"}},
        }}
        outb["transport"] = {{"type": "ws", "path": WS_PATH, "headers": {{"Host": SNI}}}}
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


def start_and_verify_host(ip, port):
    last_err = None
    for _ in range(15):
        try:
            return ssh_py(
                ip,
                f"""
import subprocess, time
subprocess.run(["systemctl", "start", "sirius"], check=True)
time.sleep(2)
act = subprocess.run(["systemctl", "is-active", "sirius"], capture_output=True, text=True).stdout.strip()
ss = subprocess.run(["ss", "-tlnp"], capture_output=True, text=True).stdout
has_port = ":{port} " in ss or ":{port}\\t" in ss or f":{port}" in ss
assert act == "active" and has_port, f"host verify failed: act={{act}} port={port}"
print(f"active={{act}} listen_{port}={{has_port}}")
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


def wait_bi_geoip_ru_multi(expected):
    """expected: list of (ip, port, mode)"""
    ips = [x[0] for x in expected]
    exp_map = {ip: (str(port), mode) for ip, port, mode in expected}
    ip_list = ",".join(f"'{x}'" for x in ips)

    for attempt in range(24):
        out = C.run_bastion_bi_script(f"""
rows = q("SELECT server, port, status, health, delivery_mode, country_code, city_name, COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config,'$.tls.server_name')),'-') FROM nodes WHERE server IN ({ip_list}) AND status=10")
for r in rows:
    print("\\t".join(r))
""", timeout=30)
        ok_ips = set()
        for ln in out.splitlines():
            parts = ln.split("\t")
            if len(parts) >= 8 and parts[2] == "10" and parts[3] == "10":
                ip = parts[0]
                if ip in exp_map and (parts[1], parts[4]) == exp_map[ip]:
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
nodes_rows = q("SELECT server, port, status, health, delivery_mode, country_code, city_name, COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config,'$.tls.server_name')),'-'), conns_num FROM nodes WHERE server IN ({ip_list}) AND status=10 ORDER BY server")
ru_rows = q("SELECT server, country_key, delivery_mode, COALESCE(tls_server_name,'-') FROM node_delivery_assignments WHERE server IN ({ip_list}) AND country_key='RU' ORDER BY server")
print(f"=== BI_NODES ({{len(nodes_rows)}}/{len(ips)}) ===")
for r in nodes_rows:
    print("\\t".join(r))
print(f"=== BI_RU_ASSIGNMENTS ({{len(ru_rows)}}/{len(ips)}) ===")
for r in ru_rows:
    print("\\t".join(r))
""", timeout=30)


def deploy_zenlayer(dry_run=False):
    with open(ZEN_ACTIVE_PATH, "r", encoding="utf-8") as f:
        active_doc = json.load(f)
    by_ip = {n["ip"]: n for n in active_doc["nodes"]}

    zec = ZecClient()
    reg_cache = {}
    pool_cache = {}
    chosen_ips = set()
    plan = []

    inst_ids = [by_ip[ip]["instance_id"] for ip, _, _ in ZEN_TARGETS]
    inst_resp = zec.call("DescribeInstances", {"instanceIds": inst_ids})["response"]["dataSet"]
    inst_map = {d["instanceId"]: d for d in inst_resp}

    for old_ip, prof_key, sni in ZEN_TARGETS:
        node = by_ip[old_ip]
        prof = PROFILES[prof_key]
        a, b, c, _ = old_ip.split(".")
        reg_path = os.path.join(ZEN_STATE_DIR, f"allocated_{a}_{b}_{c}.json")
        if reg_path not in reg_cache:
            with open(reg_path, "r", encoding="utf-8") as f:
                reg_cache[reg_path] = json.load(f)
            pool_cache[reg_path] = zec.list_cidr_eips(reg_cache[reg_path]["cidr_id"])

        reg = reg_cache[reg_path]
        used = set(reg["allocated_ips"]) | chosen_ips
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

    print("=== ZENLAYER A/B SENTINEL PLAN (6 VMs) ===", flush=True)
    for p in plan:
        print(f"  {p['name']:18s}: {p['old_ip']:15s} -> {p['new_ip']:15s}:{p['port']:<4d} [{p['arm']}] sni={p['sni']}", flush=True)
    if dry_run:
        return

    print("=== ZEN STEP 1: PREP PROTOCOL & STOP SIRIUS ===", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(prep_protocol_on_host, p["old_ip"], p["profile"], p["sni"], True): p for p in plan}
        for fut in concurrent.futures.as_completed(futs):
            p = futs[fut]
            print(f"  {p['name']} ({p['old_ip']}): {fut.result()}", flush=True)

    print("=== ZEN STEP 2: UNASSOCIATE OLD EIPS ===", flush=True)
    old_ids = [p["old_eip_id"] for p in plan]
    zec.call("UnassociateEipAddress", {"eipIds": old_ids})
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

    print("=== ZEN STEP 4: UPDATE REGISTRIES ===", flush=True)
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S CST")
    by_old = {p["old_ip"]: p for p in plan}
    for reg_path, reg in reg_cache.items():
        for p in plan:
            if p["reg_path"] != reg_path:
                continue
            old_ip, new_ip = p["old_ip"], p["new_ip"]
            if new_ip not in reg["allocated_ips"]:
                reg["allocated_ips"].append(new_ip)
            reg["active_ips"] = [x for x in reg["active_ips"] if x != old_ip]
            if new_ip not in reg["active_ips"]:
                reg["active_ips"].append(new_ip)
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
        print(f"  UPDATED {os.path.basename(reg_path)}: active={reg['active_count']} retired={reg['retired_count']} rem={reg['remaining_count']}", flush=True)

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
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(start_and_verify_host, p["new_ip"], p["port"]): p for p in plan}
        for fut in concurrent.futures.as_completed(futs):
            p = futs[fut]
            print(f"  HOST_OK {p['name']} ({p['new_ip']}:{p['port']}): {fut.result()}", flush=True)

    print(probe_from_de_neighbor_ports([(p["new_ip"], p["port"]) for p in plan]), flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = [ex.submit(gp_probe, p["new_ip"], p["port"]) for p in plan]
        for fut in futs:
            print(" ", fut.result(), flush=True)

    print(wait_bi_geoip_ru_multi([(p["new_ip"], p["port"], p["mode"]) for p in plan]), flush=True)
    print("=== ZENLAYER A/B SENTINEL DEPLOY COMPLETE ===", flush=True)


def deploy_kaopu(dry_run=False, batch_label="b101-ab-sentinels"):
    # Check no concurrent swap processes
    ps = subprocess.run("ps aux | grep -E 'swap_eip|prep_upgrade' | grep -v grep", shell=True, capture_output=True, text=True)
    if ps.stdout.strip():
        raise RuntimeError(f"Concurrent swap process detected:\n{ps.stdout}")

    print(f"=== KAOPU A/B SENTINEL PLAN ({len(KAOPU_TARGETS)} VMs, label={batch_label}) ===", flush=True)
    for old_ip, prof_key, sni in KAOPU_TARGETS:
        prof = PROFILES[prof_key]
        print(f"  {old_ip:15s} -> fresh same-/24 EIP :{prof['port']:<4d} [{prof['arm']}] sni={sni}", flush=True)
    if dry_run:
        return

    # 1. Prep protocol & stop sirius on all 8 Kaopu VMs in parallel
    print("=== KAOPU STEP 1: PREP PROTOCOL & STOP SIRIUS ===", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(prep_protocol_on_host, ip, prof_key, sni, False): (ip, prof_key, sni) for ip, prof_key, sni in KAOPU_TARGETS}
        for fut in concurrent.futures.as_completed(futs):
            ip, prof_key, sni = futs[fut]
            print(f"  {ip}: {fut.result()}", flush=True)

    # 2. Pre-update port/style/fp/sni on the old active_allocations so swap_eip_keep_config.py carries them over cleanly
    print("=== KAOPU STEP 2: UPDATE PRE-SWAP METADATA IN REGISTRY ===", flush=True)
    target_map = {ip: (PROFILES[pk], sni) for ip, pk, sni in KAOPU_TARGETS}
    for fn in ("allocated_79_183_217.json", "allocated_109_64_216.json"):
        path = os.path.join(C.STATE_DIR, fn)
        with open(path, "r", encoding="utf-8") as f:
            reg = json.load(f)
        changed = False
        for a in reg["active_allocations"]:
            if a["ip"] in target_map:
                prof, sni = target_map[a["ip"]]
                a["port"] = prof["port"]
                a["style"] = prof["style"]
                a["fp"] = prof["fp"]
                a["sni"] = sni
                changed = True
        if changed:
            C.atomic_write_json(path, reg)
            print(f"  PRE-UPDATED {fn}", flush=True)

    # 3. Call swap_eip_keep_config.py serially for all 8 IPs (keeps 1-out -> 1-in, zero SECONDARY increase)
    print("=== KAOPU STEP 3: RUN swap_eip_keep_config.py ===", flush=True)
    swap_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "swap_eip_keep_config.py")
    cmd = [
        sys.executable, swap_script,
        "--label", batch_label,
        "--reason", "Deploy 4-arm A/B protocol sentinels (8443/gRPC+Reality/Vision:443/WS:2443)",
        "--skip-pre",
        "--ips", *[ip for ip, _, _ in KAOPU_TARGETS],
    ]
    proc = subprocess.run(cmd, text=True, capture_output=True)
    print(proc.stdout, flush=True)
    if proc.stderr:
        print("STDERR:", proc.stderr, flush=True)
    if proc.returncode != 0:
        raise RuntimeError(f"swap_eip_keep_config.py failed rc={proc.returncode}")

    # Parse new IPs from READY lines
    old_to_new = {}
    for ln in proc.stdout.splitlines():
        if " READY " in ln and " -> " in ln:
            # e.g. [01/08 name] READY old_ip -> new_ip:port (style)
            part = ln.split(" READY ", 1)[1]
            old_ip = part.split(" -> ", 1)[0].strip()
            new_ip = part.split(" -> ", 1)[1].split(":", 1)[0].strip()
            old_to_new[old_ip] = new_ip

    expected = []
    pairs = []
    for old_ip, prof_key, sni in KAOPU_TARGETS:
        new_ip = old_to_new.get(old_ip)
        if not new_ip:
            raise RuntimeError(f"Missing new IP mapping for {old_ip}")
        prof = PROFILES[prof_key]
        expected.append((new_ip, prof["port"], prof["mode"]))
        pairs.append((new_ip, prof["port"]))

    print("=== KAOPU STEP 4: DE NEIGHBOR + GLOBALPING + BI 65s NON-REBOUND ===", flush=True)
    print(probe_from_de_neighbor_ports(pairs), flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(gp_probe, ip, port) for ip, port in pairs]
        for fut in futs:
            print(" ", fut.result(), flush=True)

    print(wait_bi_geoip_ru_multi(expected), flush=True)

    print("=== KAOPU STEP 5: FINAL EIP AUDIT ===", flush=True)
    audit_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit_eips.py")
    ap = subprocess.run([sys.executable, audit_script], text=True, capture_output=True)
    print(ap.stdout, flush=True)
    if ap.returncode != 0 or "AUDIT_RESULT: PASS" not in ap.stdout:
        raise RuntimeError(f"audit_eips.py failed: {ap.stdout} {ap.stderr}")
    print("=== KAOPU A/B SENTINEL DEPLOY COMPLETE ===", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cloud", choices=["zenlayer", "kaopu"], required=True)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--label", default="b101-ab-sentinels")
    args = ap.parse_args()
    if args.cloud == "zenlayer":
        deploy_zenlayer(dry_run=args.dry_run)
    else:
        deploy_kaopu(dry_run=args.dry_run, batch_label=args.label)


if __name__ == "__main__":
    main()
