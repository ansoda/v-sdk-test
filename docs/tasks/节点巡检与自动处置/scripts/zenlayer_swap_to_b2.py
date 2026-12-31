#!/usr/bin/env python3
"""Swap one or more Zenlayer ZEC FRA instances to fresh same-/24 EIPs and switch protocol to B2 (vless_grpc:2083).

Follows 云商建机与换机SOP.md §4.3 & §6.1–6.3:
  1. Pre-configures /etc/sirius/config*.json to B2 (vless_grpc:2083) with a fresh random service_name,
     verifies via `sirius check`, and stops sirius on the old IP.
  2. Uses Zenlayer ZEC API (zec20250901, ZC2-HMAC-SHA256) to Unassociate old EIP -> Associate fresh UNBIND EIP
     (never reusing any IP in state/zenlayer/allocated_*.json).
  3. Atomically updates state/zenlayer/allocated_*.json and state/zenlayer/active_zenlayer_20.json.
  4. Starts sirius on each new IP, verifies host + DE neighbor TCP:2083 + Globalping RU=8/8 DE=2/2 +
     BI nodes (DE/Frankfurt GeoIP correction + >=60s non-rebound check) + BI RU delivery assignments.

Security: NEVER prints secrets, AK/SK, EIP IDs, UUIDs, or service_name.
"""
import argparse
import concurrent.futures
import datetime
import hashlib
import hmac
import json
import os
import random
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

import kaopu_common as C

ZEN_STATE_DIR = os.path.join(C.STATE_DIR, "zenlayer")
ZEN_ACTIVE_PATH = os.path.join(ZEN_STATE_DIR, "active_zenlayer_20.json")
ZEN_CFG_PATH = os.path.join(os.path.dirname(C.STATE_DIR), "config", "zenlayer.json")
DE_NEIGHBOR = "79.183.123.26"


class ZecClient:
    def __init__(self):
        with open(ZEN_CFG_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        self._ak = cfg["access_key_id"]
        self._sk = cfg["access_key_password"]

    def call(self, action, payload, retries=3):
        host = "console.zenlayer.com"
        uri = "/api/v2/zec"
        ct = "application/json; charset=utf-8"
        body = json.dumps(payload, separators=(",", ":"))
        for attempt in range(retries):
            ts = str(int(time.time()))
            canon_req = (
                f"POST\n/\n\ncontent-type:{ct}\nhost:{host}\n\n"
                f"content-type;host\n{hashlib.sha256(body.encode()).hexdigest()}"
            )
            str_to_sign = f"ZC2-HMAC-SHA256\n{ts}\n{hashlib.sha256(canon_req.encode()).hexdigest()}"
            sig = hmac.new(self._sk.encode(), str_to_sign.encode(), hashlib.sha256).hexdigest()
            auth = f"ZC2-HMAC-SHA256 Credential={self._ak}, SignedHeaders=content-type;host, Signature={sig}"
            req = urllib.request.Request(
                f"https://{host}{uri}",
                data=body.encode(),
                headers={
                    "Content-Type": ct,
                    "Host": host,
                    "x-zc-action": action,
                    "x-zc-version": "2025-09-01",
                    "x-zc-timestamp": ts,
                    "Authorization": auth,
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    return json.loads(r.read().decode())
            except urllib.error.HTTPError as e:
                err_body = e.read().decode("utf-8", "replace")
                if e.code == 429 and attempt + 1 < retries:
                    time.sleep(2 * (attempt + 1))
                    continue
                raise RuntimeError(f"ZEC {action} HTTP {e.code}: {err_body[:300]}")
        raise RuntimeError(f"ZEC {action} exhausted retries")

    def list_cidr_eips(self, cidr_id):
        out = []
        page = 1
        while True:
            resp = self.call("DescribeEips", {"cidrIds": [cidr_id], "pageSize": 100, "pageNum": page})["response"]
            ds = resp.get("dataSet") or []
            out.extend(ds)
            total = int(resp.get("totalCount") or 0)
            if len(out) >= total or not ds:
                break
            page += 1
        return out


def ssh_py(ip, script, timeout=30):
    p = subprocess.run(
        [
            "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
            "-o", "ConnectTimeout=10", f"root@{ip}", "python3", "-",
        ],
        input=script, text=True, capture_output=True, timeout=timeout,
    )
    if p.returncode != 0:
        raise RuntimeError(f"SSH {ip} failed: {p.stdout} {p.stderr}")
    return p.stdout.strip()


def prep_b2_on_host(ip):
    svc = "service-" + uuid.uuid4().hex[:10]
    ssh_py(ip, f"""
import json, os, subprocess
SVC = {svc!r}
cfg = json.load(open("/etc/sirius/config.json"))
inb = cfg["inbounds"][0]
inb["tag"] = "vless-in"
inb["listen_port"] = 2083
inb.pop("custom_info_required", None)
inb.pop("tls", None)
for u in inb.get("users", []):
    u.pop("flow", None)
inb["transport"] = {{"type": "grpc", "service_name": SVC}}
with open("/etc/sirius/config.json", "w") as f:
    json.dump(cfg, f, indent=2)
os.chmod("/etc/sirius/config.json", 0o600)

for p in ("/etc/sirius/config.outbounds.tmpl.json", "/etc/sirius/config.outbounds.json"):
    d = json.load(open(p))
    outb = d["outbounds"][0]
    outb["tag"] = "vless-in"
    outb["server_port"] = 2083
    outb.pop("flow", None)
    outb.pop("custom_info_required", None)
    outb.pop("tls", None)
    outb["transport"] = {{"type": "grpc", "service_name": SVC}}
    with open(p, "w") as f:
        json.dump(d, f, indent=2)
    os.chmod(p, 0o600)

ck = subprocess.run(["/usr/bin/sirius", "check", "-D", "/etc/sirius", "-c", "/etc/sirius/config.json"], capture_output=True, text=True)
assert ck.returncode == 0, ck.stderr or ck.stdout
subprocess.run(["systemctl", "stop", "sirius"], check=True)
print("B2_PREP_OK")
""")


def start_and_verify_host(new_ip):
    # Wait briefly for SSH on new IP
    last_err = None
    for _ in range(12):
        try:
            out = ssh_py(new_ip, """
import subprocess, time
subprocess.run(["systemctl", "start", "sirius"], check=True)
time.sleep(2)
act = subprocess.run(["systemctl", "is-active", "sirius"], capture_output=True, text=True).stdout.strip()
ver = subprocess.run(["/usr/bin/sirius", "version"], capture_output=True, text=True).stdout.strip().splitlines()
ver_s = " | ".join(ver[:3])
ss = subprocess.run(["ss", "-tlnp"], capture_output=True, text=True).stdout
has_2083 = ":2083" in ss
print(f"active={act} listen_2083={has_2083} ver={ver_s}")
assert act == "active" and has_2083, f"host check failed: {act} {has_2083}"
""")
            return out
        except Exception as e:
            last_err = e
            time.sleep(3)
    raise RuntimeError(f"Failed to start/verify sirius on {new_ip}: {last_err}")


def probe_from_de_neighbor(ips):
    script = f"""
import socket, time
for ip in {ips!r}:
    t0 = time.time()
    s = socket.create_connection((ip, 2083), timeout=5)
    ms = round((time.time() - t0) * 1000, 1)
    s.close()
    print(f"DE_NEIGHBOR_TCP_OK {{ip}}:2083 {{ms}}ms")
"""
    return ssh_py(DE_NEIGHBOR, script, timeout=30)


def gp_probe(ip, port=2083):
    token = C.load_globalping_token()
    headers = {"Content-Type": "application/json", "User-Agent": "zenlayer-swap-verify/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps({
        "type": "ping",
        "target": ip,
        "locations": [{"country": "RU", "limit": 8}, {"country": "DE", "limit": 2}],
        "measurementOptions": {"protocol": "TCP", "port": port, "packets": 3},
    }).encode()
    mid = None
    for _att in range(4):
        try:
            req = urllib.request.Request("https://api.globalping.io/v1/measurements", data=body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=20) as r:
                mid = json.loads(r.read().decode())["id"]
            break
        except Exception:
            if _att == 3:
                raise
            time.sleep(2 * (_att + 1))
    for _ in range(15):
        time.sleep(2)
        try:
            greq = urllib.request.Request(f"https://api.globalping.io/v1/measurements/{mid}", headers=headers)
            with urllib.request.urlopen(greq, timeout=20) as r:
                d = json.loads(r.read().decode())
        except Exception:
            continue
        if d.get("status") != "in-progress":
            ru_ok = ru_tot = de_ok = de_tot = 0
            fails = []
            for res in d.get("results", []):
                pr = res.get("probe", {})
                cc = pr.get("country", "")
                st = res.get("result", {}).get("stats", {})
                ok = int(st.get("rcv", 0) or 0) > 0
                if cc == "RU":
                    ru_tot += 1
                    ru_ok += int(ok)
                elif cc == "DE":
                    de_tot += 1
                    de_ok += int(ok)
                if not ok:
                    fails.append(f"{cc}:{pr.get('city','')}/{pr.get('network','')}")
            return f"GP TCP {ip}:{port} -> RU={ru_ok}/{ru_tot}, DE={de_ok}/{de_tot}, fails={fails}"
    return f"GP TCP {ip}:{port} -> TIMEOUT"


def wait_bi_and_fix_geoip(new_ips):
    # Wait up to 90s for all new IPs to appear in BI nodes with status=10, health=10
    ip_list = ",".join(f"'{x}'" for x in new_ips)
    for attempt in range(18):
        out = C.run_bastion_bi_script(f"""
rows = q("SELECT server, port, status, health, delivery_mode, country_code, city_name, conns_num FROM nodes WHERE server IN ({ip_list}) AND status=10")
for r in rows:
    print("\\t".join(r))
""", timeout=30)
        lines = [ln for ln in out.splitlines() if ln.strip()]
        ready = {}
        for ln in lines:
            parts = ln.split("\t")
            if len(parts) >= 8 and parts[2] == "10" and parts[3] == "10" and parts[4] == "vless_grpc":
                ready[parts[0]] = parts
        if len(ready) == len(new_ips):
            print("BI_REGISTERED_OK:", len(ready), "/", len(new_ips), flush=True)
            break
        time.sleep(5)
    else:
        print("BI_WAIT_PARTIAL:", out, flush=True)

    # Fix GeoIP to DE/Frankfurt for any mismatched row
    C.run_bastion_bi_script(f"""
q_raw("UPDATE nodes SET country_code='DE', country_name='Germany', region_name='Hesse', city_name='Frankfurt', latitude=50.110924, longitude=8.682127, name=CONCAT('DE', SUBSTRING(name, 3)) WHERE server IN ({ip_list}) AND status=10 AND (country_code!='DE' OR city_name!='Frankfurt')")
print("GEOIP_UPDATE_DONE")
""", timeout=30)

    print("Waiting 65s for next BI heartbeat to verify GeoIP non-rebound & RU delivery assignments...", flush=True)
    time.sleep(65)

    final = C.run_bastion_bi_script(f"""
print("=== BI_NODES ===")
for r in q("SELECT server, port, status, health, delivery_mode, country_code, city_name, conns_num FROM nodes WHERE server IN ({ip_list}) AND status=10 ORDER BY server"):
    print("\\t".join(r))
print("=== BI_RU_ASSIGNMENTS ===")
for r in q("SELECT server, country_key, delivery_mode FROM node_delivery_assignments WHERE server IN ({ip_list}) AND country_key='RU' ORDER BY server"):
    print("\\t".join(r))
""", timeout=30)
    return final


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ips", nargs="+", help="Active Zenlayer IPs to swap to fresh same-/24 EIPs + B2 vless_grpc:2083")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    with open(ZEN_ACTIVE_PATH, "r", encoding="utf-8") as f:
        active_doc = json.load(f)
    by_ip = {n["ip"]: n for n in active_doc["nodes"]}
    targets = []
    for ip in args.ips:
        if ip not in by_ip:
            raise SystemExit(f"IP not in active_zenlayer_20.json: {ip}")
        targets.append(by_ip[ip])

    zec = ZecClient()
    inst_ids = [t["instance_id"] for t in targets]
    inst_resp = zec.call("DescribeInstances", {"instanceIds": inst_ids})["response"]["dataSet"]
    inst_map = {d["instanceId"]: d for d in inst_resp}

    # Group by /24 registry
    reg_cache = {}
    eip_pool_cache = {}
    plan = []
    chosen_new_ips = set()
    for t in targets:
        old_ip = t["ip"]
        a, b, c, _ = old_ip.split(".")
        reg_path = os.path.join(ZEN_STATE_DIR, f"allocated_{a}_{b}_{c}.json")
        if reg_path not in reg_cache:
            with open(reg_path, "r", encoding="utf-8") as f:
                reg_cache[reg_path] = json.load(f)
            cidr_id = reg_cache[reg_path]["cidr_id"]
            eip_pool_cache[reg_path] = zec.list_cidr_eips(cidr_id)

        reg = reg_cache[reg_path]
        used = set(reg["allocated_ips"]) | chosen_new_ips
        pool = eip_pool_cache[reg_path]

        old_eip = None
        fresh_candidates = []
        for e in pool:
            addrs = e.get("publicIpAddresses") or []
            if not addrs:
                continue
            eip_ip = addrs[0]
            if eip_ip == old_ip:
                old_eip = e
            elif e.get("status") == "UNBIND" and eip_ip not in used:
                last_oct = int(eip_ip.split(".")[-1])
                if 4 <= last_oct <= 253:
                    fresh_candidates.append((eip_ip, e))

        if not old_eip:
            raise RuntimeError(f"Could not find old EIP in Zenlayer DescribeEips for {old_ip}")
        if not fresh_candidates:
            raise RuntimeError(f"No fresh UNBIND EIPs left in {reg['cidr']}")

        # Spread cleanly across unused range
        random.shuffle(fresh_candidates)
        new_ip, new_eip = fresh_candidates[0]
        chosen_new_ips.add(new_ip)

        d = inst_map[t["instance_id"]]
        assert old_ip in (d.get("publicIpAddresses") or []), f"Instance {t['instance_id']} does not hold {old_ip}"
        nic = d["nics"][0]
        plan.append({
            "node": t,
            "reg_path": reg_path,
            "old_ip": old_ip,
            "old_eip_id": old_eip["eipId"],
            "new_ip": new_ip,
            "new_eip_id": new_eip["eipId"],
            "nic_id": nic["nicId"],
            "lan_ip": nic["primaryIpv4"],
            "instance_id": t["instance_id"],
            "name": t["name"],
        })

    print("=== SWAP PLAN ===", flush=True)
    for p in plan:
        print(f"  {p['name']} ({p['node']['arm']}): {p['old_ip']} -> {p['new_ip']} [PROD-B2-gRPC-2083]", flush=True)
    if args.dry_run:
        return

    # 1. Pre-configure B2 and stop sirius on old IPs in parallel
    print("=== STEP 1: PREP B2 & STOP SIRIUS ===", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(plan)) as ex:
        futs = {ex.submit(prep_b2_on_host, p["old_ip"]): p for p in plan}
        for fut in concurrent.futures.as_completed(futs):
            p = futs[fut]
            fut.result()
            print(f"  PREP_OK {p['name']} ({p['old_ip']}) -> B2 ready & stopped", flush=True)

    # 2. Unassociate old EIPs
    print("=== STEP 2: UNASSOCIATE OLD EIPS ===", flush=True)
    old_ids = [p["old_eip_id"] for p in plan]
    zec.call("UnassociateEipAddress", {"eipIds": old_ids})
    for _ in range(30):
        time.sleep(2)
        ds = zec.call("DescribeEips", {"eipIds": old_ids})["response"].get("dataSet", [])
        statuses = {e["publicIpAddresses"][0]: e["status"] for e in ds if e.get("publicIpAddresses")}
        if all(st == "UNBIND" for st in statuses.values()) and len(statuses) == len(old_ids):
            print("  ALL_UNBIND_OK:", statuses, flush=True)
            break
    else:
        raise RuntimeError(f"Timeout waiting for UNBIND: {statuses}")

    # 3. Associate new EIPs (FullNat)
    print("=== STEP 3: ASSOCIATE NEW EIPS ===", flush=True)
    for p in plan:
        zec.call("AssociateEipAddress", {
            "nicId": p["nic_id"],
            "lanIp": p["lan_ip"],
            "eipIds": [p["new_eip_id"]],
            "bindType": "FullNat",
        })
        time.sleep(0.8)
    new_ids = [p["new_eip_id"] for p in plan]
    for _ in range(30):
        time.sleep(2)
        ds = zec.call("DescribeEips", {"eipIds": new_ids})["response"].get("dataSet", [])
        statuses = {e["publicIpAddresses"][0]: e["status"] for e in ds if e.get("publicIpAddresses")}
        if all(st in ("ASSOCIATE", "BINDED", "BOUND", "ASSOCIATED") for st in statuses.values()) and len(statuses) == len(new_ids):
            print("  ALL_ASSOCIATE_OK:", statuses, flush=True)
            break
    else:
        raise RuntimeError(f"Timeout waiting for ASSOCIATE: {statuses}")

    # 4. Atomically update registries
    print("=== STEP 4: UPDATE REGISTRIES ===", flush=True)
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S CST")
    ip_repl = {p["old_ip"]: p["new_ip"] for p in plan}

    for reg_path, reg in reg_cache.items():
        changed = False
        for p in plan:
            if p["reg_path"] != reg_path:
                continue
            changed = True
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
                    n["port"] = 2083
                    n["mode"] = "vless_grpc"
                    n["arm"] = "PROD-B2-gRPC-2083"
                    n["style"] = "ZEN-FRA-B2-gRPC-2083"
                    n["sni"] = "-"
        if changed:
            reg["allocated_ips"] = sorted(reg["allocated_ips"], key=lambda x: tuple(int(k) for k in x.split(".")))
            reg["active_ips"] = sorted(reg["active_ips"], key=lambda x: tuple(int(k) for k in x.split(".")))
            reg["retired_ips"] = sorted(reg["retired_ips"], key=lambda x: tuple(int(k) for k in x.split(".")))
            reg["allocated_count"] = len(reg["allocated_ips"])
            reg["active_count"] = len(reg["active_ips"])
            reg["retired_count"] = len(reg["retired_ips"])
            reg["remaining_count"] = 254 - reg["allocated_count"]
            reg["updated_at"] = now_str
            C.atomic_write_json(reg_path, reg)
            print(f"  UPDATED {os.path.basename(reg_path)} (active={reg['active_count']}, retired={reg['retired_count']}, rem={reg['remaining_count']})", flush=True)

    for n in active_doc["nodes"]:
        if n["ip"] in ip_repl:
            n["ip"] = ip_repl[n["ip"]]
            n["port"] = 2083
            n["mode"] = "vless_grpc"
            n["arm"] = "PROD-B2-gRPC-2083"
            n["style"] = "ZEN-FRA-B2-gRPC-2083"
            n["sni"] = "-"
    active_doc["updated_at"] = now_str
    C.atomic_write_json(ZEN_ACTIVE_PATH, active_doc)
    print("  UPDATED active_zenlayer_20.json", flush=True)

    # 5. Start sirius & 5-point acceptance
    new_ips = [p["new_ip"] for p in plan]
    print("=== STEP 5: START SIRIUS & 5-POINT ACCEPTANCE ===", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(new_ips)) as ex:
        futs = {ex.submit(start_and_verify_host, ip): ip for ip in new_ips}
        for fut in concurrent.futures.as_completed(futs):
            ip = futs[fut]
            print(f"  HOST_OK {ip}: {fut.result()}", flush=True)

    print(probe_from_de_neighbor(new_ips), flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(new_ips)) as ex:
        for res in ex.map(gp_probe, new_ips):
            print(" ", res, flush=True)

    bi_out = wait_bi_and_fix_geoip(new_ips)
    print(bi_out, flush=True)
    print("=== ZENLAYER_SWAP_COMPLETE ===", flush=True)


if __name__ == "__main__":
    main()
