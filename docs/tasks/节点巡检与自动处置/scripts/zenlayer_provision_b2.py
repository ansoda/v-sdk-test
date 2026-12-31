#!/usr/bin/env python3
"""Provision newly created Zenlayer ZEC FRA instances (e.g. sirius-20261229-1..30):
  1. Build & persist an idempotent dispersed EIP allocation plan (15 from 79.183.123.0/24 +
     15 from 109.64.155.0/24) following SOP §2.2 (bucketed max-distance random selection,
     never reusing any IP in state/zenlayer/allocated_*.json or historical BI nodes).
  2. Pre-configure B2 (vless_grpc:2083 + fresh random service_name + cloudflare DNS) and
     stop sirius via VPC ProxyJump BEFORE binding public EIPs (prevents BI old-protocol pollution).
  3. Bind fresh UNBIND EIPs via Zenlayer ZEC API (zec20250901, FullNat).
  4. Atomically update state/zenlayer/allocated_*.json and state/zenlayer/active_zenlayer_20.json.
  5. Start sirius and run full 5-point acceptance:
     - Host active + v1.0.44 + :2083 listen + egress == target IP
     - DE neighbor TCP:2083 reachability
     - Globalping TCP:2083 (RU=8/8, DE=2/2)
     - BI nodes (status=10, health=10, vless_grpc, DE/Frankfurt GeoIP fix + 65s non-rebound)
     - BI node_delivery_assignments (country_key='RU')

Security: NEVER prints secrets, AK/SK, EIP IDs, UUIDs, or service_name.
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
import urllib.request
import uuid

import kaopu_common as C
from zenlayer_swap_to_b2 import (
    DE_NEIGHBOR,
    ZEN_ACTIVE_PATH,
    ZEN_STATE_DIR,
    ZecClient,
    gp_probe,
    probe_from_de_neighbor,
)

JUMP_HOST = "79.183.123.26"
BASE_CIDRS = [
    ("79.183.123.0/24", "1850584338278919816", "allocated_79_183_123.json"),
    ("109.64.155.0/24", "1850584338278920072", "allocated_109_64_155.json"),
]


def plan_path_for(prefix):
    tag = prefix.strip("-").replace("sirius-", "") or "batch"
    return os.path.join(ZEN_STATE_DIR, f"provision_plan_{tag}.json")


def ssh_py(ip, script, jump=None, timeout=35):
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-o", "ConnectTimeout=10",
    ]
    if jump:
        cmd += ["-J", f"root@{jump}"]
    cmd += [f"root@{ip}", "python3", "-"]
    p = subprocess.run(cmd, input=script, text=True, capture_output=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"SSH {ip} (jump={jump}) failed: {p.stdout.strip()} {p.stderr.strip()}")
    return p.stdout.strip()


def select_dispersed_eips(pool, allocated_ips, active_ips, bi_hist_ips, count):
    used = set(allocated_ips) | set(bi_hist_ips)
    active_octs = [int(x.split(".")[-1]) for x in active_ips]
    cands = []
    for e in pool:
        addrs = e.get("publicIpAddresses") or []
        if not addrs or e.get("status") != "UNBIND":
            continue
        ip = addrs[0]
        oct4 = int(ip.split(".")[-1])
        if 4 <= oct4 <= 253 and ip not in used:
            cands.append((oct4, ip, e["eipId"]))
    cands.sort(key=lambda x: x[0])
    if len(cands) < count:
        raise RuntimeError(f"Not enough fresh UNBIND EIPs: need {count}, found {len(cands)}")

    rng = random.SystemRandom()
    chosen = []
    chosen_octs = list(active_octs)
    bucket_size = len(cands) / float(count)
    for i in range(count):
        lo = int(round(i * bucket_size))
        hi = int(round((i + 1) * bucket_size))
        bucket = cands[lo:hi]
        if not bucket:
            raise RuntimeError(f"Empty bucket {i}")
        scored = []
        for oct4, ip, eid in bucket:
            min_d = min((abs(oct4 - a) for a in chosen_octs), default=255)
            scored.append((min_d, oct4, ip, eid))
        scored.sort(key=lambda x: (-x[0], x[1]))
        top_k = scored[: min(6, len(scored))]
        _, oct4, ip, eid = rng.choice(top_k)
        chosen.append((ip, eid))
        chosen_octs.append(oct4)
    return chosen


def get_bi_historical_ips():
    out = C.run_bastion_bi_script(
        "for r in q(\"SELECT DISTINCT server FROM nodes WHERE server LIKE '79.183.123.%' OR server LIKE '109.64.155.%' UNION SELECT DISTINCT server FROM node_delivery_assignments WHERE server LIKE '79.183.123.%' OR server LIKE '109.64.155.%'\"): print(r[0])",
        timeout=30,
    )
    return {ln.strip() for ln in out.splitlines() if ln.strip()}


def build_or_load_plan(prefix, expected_count=0, refresh=False):
    plan_path = plan_path_for(prefix)
    if os.path.exists(plan_path) and not refresh:
        with open(plan_path, "r", encoding="utf-8") as f:
            return json.load(f), plan_path

    zec = ZecClient()
    insts = []
    page = 1
    while True:
        resp = zec.call("DescribeInstances", {"pageSize": 100, "pageNum": page})["response"]
        ds = resp.get("dataSet") or []
        insts.extend(ds)
        if len(insts) >= int(resp.get("totalCount") or 0) or not ds:
            break
        page += 1

    matched = [i for i in insts if (i.get("instanceName") or "").startswith(prefix)]
    matched.sort(key=lambda x: int(x["instanceName"].split("-")[-1]) if x["instanceName"].split("-")[-1].isdigit() else 999)
    if expected_count and len(matched) != expected_count:
        raise RuntimeError(f"Expected {expected_count} instances matching {prefix}, found {len(matched)}")
    if not matched:
        raise RuntimeError(f"No instances matching {prefix}")
    for i in matched:
        if i.get("status") != "RUNNING":
            raise RuntimeError(f"Instance {i['instanceName']} status={i.get('status')} != RUNNING")
        if i.get("publicIpAddresses"):
            raise RuntimeError(f"Instance {i['instanceName']} already has public IPs: {i.get('publicIpAddresses')}")

    bi_hist = get_bi_historical_ips()
    n_total = len(matched)
    c1 = n_total // 2
    c2 = n_total - c1
    cidr_specs = [
        (*BASE_CIDRS[0], c1),
        (*BASE_CIDRS[1], c2),
    ]
    plan_items = []
    idx = 0
    for cidr, cidr_id, reg_file, cnt in cidr_specs:
        if cnt <= 0:
            continue
        reg_path = os.path.join(ZEN_STATE_DIR, reg_file)
        with open(reg_path, "r", encoding="utf-8") as f:
            reg = json.load(f)
        pool = zec.list_cidr_eips(cidr_id)
        chosen = select_dispersed_eips(pool, reg["allocated_ips"], reg["active_ips"], bi_hist, cnt)
        for ip, eid in chosen:
            inst = matched[idx]
            idx += 1
            nic = inst["nics"][0]
            plan_items.append({
                "index": idx,
                "name": inst["instanceName"],
                "instance_id": inst["instanceId"],
                "nic_id": nic["nicId"],
                "lan_ip": nic["primaryIpv4"],
                "cidr": cidr,
                "reg_file": reg_file,
                "target_ip": ip,
                "target_eip_id": eid,
                "stage": "planned",
            })

    plan = {
        "created_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S CST"),
        "prefix": prefix,
        "count": len(plan_items),
        "items": plan_items,
    }
    C.atomic_write_json(plan_path, plan)
    return plan, plan_path


def prep_b2_via_vpc(lan_ip):
    svc = "service-" + uuid.uuid4().hex[:10]
    script = f"""
import hashlib, json, os, subprocess
SVC = {svc!r}
subprocess.run(["systemctl", "stop", "sirius"], check=False)
subprocess.run(["systemctl", "stop", "caddy"], check=False)
subprocess.run(["systemctl", "disable", "caddy"], check=False)

cfg = json.load(open("/etc/sirius/config.json"))
if "dns" in cfg:
    cfg["dns"]["final"] = "cloudflare"
if "route" in cfg:
    cfg["route"]["default_domain_resolver"] = "cloudflare"
    rules = cfg["route"].setdefault("rules", [])
    gstatic_rule = {{
        "domain": ["www.gstatic.com"],
        "port": [80],
        "network": "tcp",
        "outbound": "sirius-local-http",
    }}
    if not any(
        r.get("outbound") == "sirius-local-http"
        and r.get("domain") == ["www.gstatic.com"]
        and r.get("port") == [80]
        and r.get("network") == "tcp"
        for r in rules
    ):
        ins = next((i + 1 for i, r in enumerate(rules) if r.get("outbound") == "sirius-local-http"), 0)
        first_guard = next((i for i, r in enumerate(rules) if r.get("ip_is_private") or "conn_type" in r), len(rules))
        rules.insert(min(ins, first_guard), gstatic_rule)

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
st = subprocess.run(["systemctl", "is-active", "sirius"], capture_output=True, text=True).stdout.strip()
assert st != "active", f"sirius still active: {{st}}"
h = hashlib.sha256(open("/usr/bin/sirius", "rb").read()).hexdigest()[:12]
print(f"PREP_OK sha={{h}}")
"""
    return ssh_py(lan_ip, script, jump=JUMP_HOST, timeout=45)


def start_and_verify_public(ip):
    last_err = None
    for _ in range(15):
        try:
            return ssh_py(
                ip,
                f"""
import subprocess, time, urllib.request
subprocess.run(["systemctl", "start", "sirius"], check=True)
time.sleep(2)
act = subprocess.run(["systemctl", "is-active", "sirius"], capture_output=True, text=True).stdout.strip()
ver = subprocess.run(["/usr/bin/sirius", "version"], capture_output=True, text=True).stdout.strip().splitlines()
ver_s = " | ".join(ver[:3])
ss = subprocess.run(["ss", "-tlnp"], capture_output=True, text=True).stdout
has_2083 = ":2083" in ss
egress = ""
for url in ("http://ip.vorigins.pro", "https://api.ipify.org"):
    try:
        egress = urllib.request.urlopen(url, timeout=6).read().decode().strip()
        if egress:
            break
    except Exception:
        pass
assert act == "active" and has_2083, f"host check failed: {{act}} {{has_2083}}"
assert egress == {ip!r}, f"egress mismatch: {{egress}} != {ip}"
print(f"active={{act}} listen_2083={{has_2083}} egress={{egress}} ver={{ver_s}}")
""",
                timeout=40,
            )
        except Exception as e:
            last_err = e
            time.sleep(3)
    raise RuntimeError(f"Host start/verify failed on {ip}: {last_err}")


def update_registries_atomic(items):
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S CST")
    by_reg = {}
    for it in items:
        by_reg.setdefault(it["reg_file"], []).append(it)

    for reg_file, grp in by_reg.items():
        reg_path = os.path.join(ZEN_STATE_DIR, reg_file)
        with open(reg_path, "r", encoding="utf-8") as f:
            reg = json.load(f)
        existing_node_ips = {n["ip"] for n in reg.get("active_nodes", [])}
        for it in grp:
            ip = it["target_ip"]
            if ip not in reg["allocated_ips"]:
                reg["allocated_ips"].append(ip)
            if ip not in reg["active_ips"]:
                reg["active_ips"].append(ip)
            if ip not in existing_node_ips:
                reg["active_nodes"].append({
                    "name": it["name"],
                    "instance_id": it["instance_id"],
                    "ip": ip,
                    "private_ip": it["lan_ip"],
                    "port": 2083,
                    "style": "ZEN-FRA-B2-gRPC-2083",
                    "arm": "PROD-B2-gRPC-2083",
                    "mode": "vless_grpc",
                    "sni": "-",
                })
                existing_node_ips.add(ip)

        reg["allocated_ips"] = sorted(reg["allocated_ips"], key=lambda x: tuple(int(k) for k in x.split(".")))
        reg["active_ips"] = sorted(reg["active_ips"], key=lambda x: tuple(int(k) for k in x.split(".")))
        reg["retired_ips"] = sorted(reg["retired_ips"], key=lambda x: tuple(int(k) for k in x.split(".")))
        assert not (set(reg["active_ips"]) & set(reg["retired_ips"])), f"overlap in {reg_file}"
        assert (set(reg["active_ips"]) | set(reg["retired_ips"])) == set(reg["allocated_ips"]), f"union mismatch in {reg_file}"
        reg["allocated_count"] = len(reg["allocated_ips"])
        reg["active_count"] = len(reg["active_ips"])
        reg["retired_count"] = len(reg["retired_ips"])
        reg["remaining_count"] = 254 - reg["allocated_count"]
        reg["updated_at"] = now_str
        C.atomic_write_json(reg_path, reg)
        print(f"  UPDATED {reg_file}: active={reg['active_count']} retired={reg['retired_count']} rem={reg['remaining_count']}", flush=True)

    with open(ZEN_ACTIVE_PATH, "r", encoding="utf-8") as f:
        active_doc = json.load(f)
    existing_ips = {n["ip"] for n in active_doc["nodes"]}
    for it in items:
        ip = it["target_ip"]
        if ip not in existing_ips:
            active_doc["nodes"].append({
                "name": it["name"],
                "instance_id": it["instance_id"],
                "ip": ip,
                "private_ip": it["lan_ip"],
                "port": 2083,
                "style": "ZEN-FRA-B2-gRPC-2083",
                "arm": "PROD-B2-gRPC-2083",
                "mode": "vless_grpc",
                "sni": "-",
            })
            existing_ips.add(ip)
    active_doc["active_count"] = len(active_doc["nodes"])
    active_doc["protocol"] = f"vless_grpc ({active_doc['active_count']}x FRA 4C8G: {active_doc['active_count'] - 4}x PROD B2 + 2x AB-A + 2x AB-B)"
    active_doc["updated_at"] = now_str
    C.atomic_write_json(ZEN_ACTIVE_PATH, active_doc)
    print(f"  UPDATED active_zenlayer_20.json: active_count={active_doc['active_count']}", flush=True)


def wait_bi_geoip_and_ru(ips):
    ip_list = ",".join(f"'{x}'" for x in ips)
    for attempt in range(24):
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
        if len(ready) == len(ips):
            print(f"BI_REGISTERED_OK: {len(ready)}/{len(ips)}", flush=True)
            break
        if attempt % 4 == 0:
            print(f"  waiting BI registration: {len(ready)}/{len(ips)}...", flush=True)
        time.sleep(5)
    else:
        print(f"BI_REGISTERED_PARTIAL: {len(ready)}/{len(ips)}", flush=True)

    C.run_bastion_bi_script(f"""
q_raw("UPDATE nodes SET country_code='DE', country_name='Germany', region_name='Hesse', city_name='Frankfurt', latitude=50.110924, longitude=8.682127, name=CONCAT('DE', SUBSTRING(name, 3)) WHERE server IN ({ip_list}) AND status=10 AND (country_code!='DE' OR city_name!='Frankfurt')")
print("GEOIP_UPDATE_DONE")
""", timeout=30)

    print("Waiting 65s for next BI heartbeat to verify GeoIP non-rebound & RU delivery assignments...", flush=True)
    time.sleep(65)

    final = C.run_bastion_bi_script(f"""
nodes_rows = q("SELECT server, port, status, health, delivery_mode, country_code, city_name, conns_num FROM nodes WHERE server IN ({ip_list}) AND status=10 ORDER BY server")
ru_rows = q("SELECT server, country_key, delivery_mode FROM node_delivery_assignments WHERE server IN ({ip_list}) AND country_key='RU' ORDER BY server")
print(f"=== BI_NODES ({{len(nodes_rows)}}/{len(ips)}) ===")
for r in nodes_rows:
    print("\\t".join(r))
print(f"=== BI_RU_ASSIGNMENTS ({{len(ru_rows)}}/{len(ips)}) ===")
for r in ru_rows:
    print("\\t".join(r))
""", timeout=30)
    return final


def execute_batch(plan, selected_items, plan_path):
    zec = ZecClient()

    # Step 1: Pre-configure B2 & stop sirius via VPC jump BEFORE EIP bind
    to_prep = [it for it in selected_items if it.get("stage") in ("planned",)]
    if to_prep:
        print(f"=== STEP 1: VPC PRE-CONFIG B2 & STOP SIRIUS ({len(to_prep)} VMs) ===", flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(to_prep))) as ex:
            futs = {ex.submit(prep_b2_via_vpc, it["lan_ip"]): it for it in to_prep}
            for fut in concurrent.futures.as_completed(futs):
                it = futs[fut]
                res = fut.result()
                it["stage"] = "prepped"
                print(f"  {it['name']} ({it['lan_ip']}): {res}", flush=True)
        C.atomic_write_json(plan_path, plan)

    # Step 2: Associate fresh EIPs via ZEC API
    to_bind = [it for it in selected_items if it.get("stage") in ("prepped",)]
    if to_bind:
        print(f"=== STEP 2: ASSOCIATE FRESH EIPS ({len(to_bind)} VMs) ===", flush=True)
        for it in to_bind:
            zec.call("AssociateEipAddress", {
                "nicId": it["nic_id"],
                "lanIp": it["lan_ip"],
                "eipIds": [it["target_eip_id"]],
                "bindType": "FullNat",
            })
            time.sleep(0.5)

        eids = [it["target_eip_id"] for it in to_bind]
        for _ in range(40):
            time.sleep(2)
            ds = zec.call("DescribeEips", {"eipIds": eids, "pageSize": 100})["response"].get("dataSet", [])
            st_map = {e["publicIpAddresses"][0]: e["status"] for e in ds if e.get("publicIpAddresses")}
            bound_cnt = sum(1 for st in st_map.values() if st in ("ASSOCIATE", "BINDED", "BOUND", "ASSOCIATED"))
            if bound_cnt == len(to_bind):
                print(f"  ALL_ASSOCIATE_OK: {bound_cnt}/{len(to_bind)}", flush=True)
                break
        else:
            raise RuntimeError(f"Timeout waiting for ASSOCIATE: {bound_cnt}/{len(to_bind)}")

        for it in to_bind:
            it["stage"] = "bound"
        C.atomic_write_json(plan_path, plan)

    # Step 3: Atomically update registries
    print(f"=== STEP 3: UPDATE REGISTRIES ({len(selected_items)} VMs) ===", flush=True)
    update_registries_atomic(selected_items)

    # Step 4: Start sirius & verify host + DE neighbor + Globalping + BI
    ips = [it["target_ip"] for it in selected_items]
    print(f"=== STEP 4: START SIRIUS & HOST VERIFY ({len(ips)} VMs) ===", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, len(ips))) as ex:
        futs = {ex.submit(start_and_verify_public, it["target_ip"]): it for it in selected_items}
        for fut in concurrent.futures.as_completed(futs):
            it = futs[fut]
            res = fut.result()
            it["stage"] = "started"
            print(f"  HOST_OK {it['name']} ({it['target_ip']}): {res}", flush=True)
    C.atomic_write_json(plan_path, plan)

    print(f"=== STEP 5A: DE NEIGHBOR TCP:2083 ({len(ips)} VMs) ===", flush=True)
    print(probe_from_de_neighbor(ips), flush=True)

    print(f"=== STEP 5B: GLOBALPING RU=8 DE=2 ({len(ips)} VMs) ===", flush=True)
    gp_fail = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(ips))) as ex:
        for res in ex.map(gp_probe, ips):
            print(" ", res, flush=True)
            if "RU=8/8" not in res or "DE=2/2" not in res:
                gp_fail += 1
    print(f"  GLOBALPING_SUMMARY: total={len(ips)} non_perfect={gp_fail}", flush=True)

    print(f"=== STEP 5C: BI REGISTRATION, GEOIP & RU DELIVERY ({len(ips)} VMs) ===", flush=True)
    bi_out = wait_bi_geoip_and_ru(ips)
    print(bi_out, flush=True)

    for it in selected_items:
        it["stage"] = "done"
    C.atomic_write_json(plan_path, plan)
    print(f"=== BATCH COMPLETE ({len(selected_items)} VMs) ===", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="sirius-20261229-")
    ap.add_argument("--count", type=int, default=0, help="Optional expected VM count check")
    ap.add_argument("--plan-only", action="store_true")
    ap.add_argument("--refresh-plan", action="store_true")
    ap.add_argument("--canary", action="store_true", help="Provision only the 1st instance (index 1)")
    ap.add_argument("--rest", action="store_true", help="Provision remaining instances (index 2..N)")
    args = ap.parse_args()

    plan, plan_path = build_or_load_plan(args.prefix, expected_count=args.count, refresh=args.refresh_plan)
    print(f"=== PROVISION PLAN ({plan['count']} VMs, created={plan['created_at']}) ===", flush=True)
    for it in plan["items"]:
        print(f"  [{it['index']:02d}] {it['name']:18s} lan={it['lan_ip']:14s} -> {it['target_ip']:15s} ({it['cidr']}) stage={it['stage']}", flush=True)

    if args.plan_only:
        return
    if args.canary:
        execute_batch(plan, [plan["items"][0]], plan_path)
    elif args.rest:
        rest = [it for it in plan["items"][1:] if it.get("stage") != "done"]
        if not rest:
            print("All remaining items already done.")
            return
        execute_batch(plan, rest, plan_path)
    else:
        pending = [it for it in plan["items"] if it.get("stage") != "done"]
        execute_batch(plan, pending, plan_path)


if __name__ == "__main__":
    main()
