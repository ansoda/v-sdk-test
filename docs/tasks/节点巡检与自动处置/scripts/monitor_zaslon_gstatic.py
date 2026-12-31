#!/usr/bin/env python3
"""Monitor ZaslonVPN (iOS) single-product `ping_target=http://www.gstatic.com/generate_204` canary:
  1. Isolation & adoption check via 47.77.226.229 ascendup_access_rpc.log + sirius.log (since deploy_ts):
     - ZaslonVPN (iOS) version distribution (2027010101 vs 2026101701) & active delivery count.
     - Other apps version distribution (confirming non-Zaslon apps stay on / revert to 2026101701).
  2. BI health comparison (node_latency_stats last 15m & 60m RU):
     - ZaslonVPN (iOS) vs other iOS apps connectivity %, sample count N, and median latency.
  3. 201-server edge log scan (`--> www.gstatic.com:80` in last 10m), cross-matched against ZaslonVPN client IPs.

Security: NEVER prints raw product_code, UUID, secrets, keys, or tokens.
"""
import argparse
import base64
import concurrent.futures
import datetime
import json
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import kaopu_common as C
from rollout_gstatic_local_http import list_all_fleet_vms

DEPLOY_TS_DEFAULT = "2027-01-01 02:16:48"
JUMP_FALLBACK = "root@109.64.216.215"


def query_bastion_metrics(deploy_ts, edge_window_min):
    pwd_b64 = base64.b64encode(C.load_bi_password().encode("utf-8")).decode("ascii")
    since_edge = (
        datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8)))
        - datetime.timedelta(minutes=edge_window_min)
    ).strftime("%Y-%m-%d %H:%M:%S")
    script = f"""
import base64, json, os, re, subprocess

env = os.environ.copy()
env["MYSQL_PWD"] = base64.b64decode({pwd_b64!r}).decode("utf-8")

def q(sql):
    p = subprocess.run(
        ["mysql", "-h", {C.BI_DB_HOST!r}, "-P", {C.BI_DB_PORT!r}, "-u", {C.BI_DB_USER!r}, {C.BI_DB_NAME!r}, "-N", "-B"],
        input=sql, capture_output=True, text=True, env=env, timeout=30,
    )
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip()[:200])
    return [l.split("\\t") for l in p.stdout.splitlines() if l.strip()]

rows = q("SELECT code FROM products WHERE name='ZaslonVPN' AND deleted_at IS NULL LIMIT 1;")
zcode = rows[0][0].strip()

# 1. BI health comparison (ZaslonVPN vs other iOS apps, RU, last 15m and 60m)
ios_all = {sorted(list(C.IOS_PRODS))!r}
other_ios = [x for x in ios_all if x != zcode]
in_other = ",".join(repr(x) for x in other_ios) if other_ios else "''"
bi_rows = q(f'''
SELECT
  CASE WHEN product_code = {{zcode!r}} THEN 'ZaslonVPN_iOS'
       WHEN product_code IN ({{in_other}}) THEN 'Other_iOS'
       ELSE 'Other_Non_iOS' END AS grp,
  SUM(CASE WHEN window_start >= UNIX_TIMESTAMP() - 900 THEN sample_count ELSE 0 END) AS n15,
  ROUND(100.0 * SUM(CASE WHEN window_start >= UNIX_TIMESTAMP() - 900 THEN (sample_count - b4) ELSE 0 END)
        / NULLIF(SUM(CASE WHEN window_start >= UNIX_TIMESTAMP() - 900 THEN sample_count ELSE 0 END), 0), 2) AS ok15,
  ROUND(SUM(CASE WHEN window_start >= UNIX_TIMESTAMP() - 900 THEN sum_ms ELSE 0 END)
        / NULLIF(SUM(CASE WHEN window_start >= UNIX_TIMESTAMP() - 900 THEN (sample_count - b4) ELSE 0 END), 0), 1) AS ms15,
  SUM(sample_count) AS n60,
  ROUND(100.0 * SUM(sample_count - b4) / NULLIF(SUM(sample_count), 0), 2) AS ok60,
  ROUND(SUM(sum_ms) / NULLIF(SUM(sample_count - b4), 0), 1) AS ms60
FROM node_client_asn_stats
WHERE country_code = 'RU'
  AND window_start >= UNIX_TIMESTAMP() - 3600
GROUP BY grp;
''')

# 2. Extract ZaslonVPN client IPs from sirius.log since deploy_ts
deploy_ts = {deploy_ts!r}
since_edge = {since_edge!r}
z_reqs = 0
z_uuids = set()
z_ips = set()
other_reqs = 0
p_sirius = "/var/log/ascendup/sirius.log"
if os.path.exists(p_sirius):
    with open(p_sirius, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        sz = f.tell()
        f.seek(max(0, sz - 60 * 1024 * 1024))
        if sz > 60 * 1024 * 1024:
            f.readline()
        for ln in f:
            if "sirius init decided" not in ln or ln[:19] < deploy_ts:
                continue
            if zcode in ln:
                z_reqs += 1
                parts = ln.split("\\t", 3)
                if len(parts) >= 4:
                    try:
                        j = json.loads(parts[3])
                        u = j.get("device_uuid")
                        if u:
                            z_uuids.add(u)
                        for k in ("xff_client_ip", "sdk_client_ip", "reported_client_ip"):
                            ip = (j.get(k) or "").strip()
                            if ip and "." in ip:
                                z_ips.add(ip)
                    except Exception:
                        pass
            else:
                other_reqs += 1

# 3. Check ascendup_access_rpc.log (1/50 sampled) since deploy_ts for Zaslon vs Others
z_rpc = {{"total": 0, "delivered": 0, "v_2027010101": 0, "v_2026101701": 0, "v_other": 0}}
o_rpc = {{"total": 0, "delivered": 0, "v_2027010101": 0, "v_2026101701": 0, "v_other": 0}}
p_rpc = "/var/log/ascendup/ascendup_access_rpc.log"
if os.path.exists(p_rpc):
    with open(p_rpc, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        sz = f.tell()
        f.seek(max(0, sz - 60 * 1024 * 1024))
        if sz > 60 * 1024 * 1024:
            f.readline()
        for ln in f:
            if ln[:19] < deploy_ts or "InitService" not in ln:
                continue
            bucket = z_rpc if zcode in ln else o_rpc
            bucket["total"] += 1
            if '"LineConfig":{"len":0' not in ln and '"LineConfig"' in ln:
                bucket["delivered"] += 1
            m = re.search(r'"line_config":\\{{[^}}]*?"version":(\\d+)', ln)
            v = m.group(1) if m else ""
            if v == "2027010101":
                bucket["v_2027010101"] += 1
            elif v == "2026101701":
                bucket["v_2026101701"] += 1
            else:
                bucket["v_other"] += 1

print(json.dumps({{
    "since_edge": since_edge,
    "bi_rows": bi_rows,
    "zaslon_init_reqs": z_reqs,
    "zaslon_unique_devices": len(z_uuids),
    "zaslon_ips": sorted(z_ips),
    "other_init_reqs": other_reqs,
    "zaslon_rpc_sampled": z_rpc,
    "other_rpc_sampled": o_rpc,
}}))
"""
    p = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", C.BASTION_HOST, "python3 -"],
        input=script, capture_output=True, text=True, timeout=60,
    )
    if p.returncode != 0:
        raise RuntimeError(f"Bastion metrics failed: {p.stderr or p.stdout}")
    return json.loads(p.stdout.strip())


def scan_edge_host(ip, since_core):
    remote_py = f"""
import json, os, re
p = "/var/log/sirius/sirius.log"
if not os.path.exists(p):
    print(json.dumps({{"g80": [], "cf80": 0}}))
    raise SystemExit(0)
since = {since_core!r}
g80 = []
cf80 = 0
with open(p, "r", encoding="utf-8", errors="ignore") as f:
    f.seek(0, os.SEEK_END)
    sz = f.tell()
    f.seek(max(0, sz - 30 * 1024 * 1024))
    if sz > 30 * 1024 * 1024:
        f.readline()
    for ln in f:
        is_g = "--> www.gstatic.com:80 " in ln
        is_c = "--> cp.cloudflare.com:80 " in ln
        if not (is_g or is_c):
            continue
        m_ts = re.search(r"(\\d{{4}}-\\d{{2}}-\\d{{2}} \\d{{2}}:\\d{{2}}:\\d{{2}})", ln[:35])
        if m_ts and m_ts.group(1) < since:
            continue
        if "127.0.0.1:" in ln:
            continue
        if is_c:
            cf80 += 1
        else:
            m_ip = re.search(r"\\[TCP\\] ([0-9a-fA-F.:]+):\\d+ --> www\\.gstatic\\.com:80", ln)
            src = m_ip.group(1) if m_ip else ""
            outb = "localhttp" if "sirius_local_http" in ln else "direct"
            g80.append([src, outb])
print(json.dumps({{"g80": g80, "cf80": cf80}}))
"""
    base_opts = [
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=8",
    ]
    attempts = [None] + ([JUMP_FALLBACK] if ip != "109.64.216.215" else [])
    for jump in attempts:
        cmd = ["ssh"] + base_opts + (["-J", jump] if jump else []) + [f"root@{ip}", "python3 -"]
        try:
            p = subprocess.run(cmd, input=remote_py, capture_output=True, text=True, timeout=22)
            if p.returncode == 0 and p.stdout.strip():
                return ip, True, json.loads(p.stdout.strip())
        except Exception:
            continue
    return ip, False, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--deploy-ts", default=DEPLOY_TS_DEFAULT)
    ap.add_argument("--window-min", type=int, default=10)
    args = ap.parse_args()

    print(f"=== ZASLONVPN (iOS) GSTATIC CANARY MONITOR @ {C.cst_now()} ===")
    m = query_bastion_metrics(args.deploy_ts, args.window_min)
    z_ips = set(m["zaslon_ips"])
    print(
        f"INIT_LOG (since {args.deploy_ts}): "
        f"ZaslonVPN_iOS reqs={m['zaslon_init_reqs']} unique_devices={m['zaslon_unique_devices']} unique_ips={len(z_ips)} | "
        f"Other_Apps reqs={m['other_init_reqs']}"
    )
    zr, orp = m["zaslon_rpc_sampled"], m["other_rpc_sampled"]
    print(
        f"RPC_SAMPLED (1/50, since {args.deploy_ts}):\n"
        f"  ZaslonVPN_iOS: n={zr['total']} delivered={zr['delivered']} v2027010101={zr['v_2027010101']} v2026101701={zr['v_2026101701']}\n"
        f"  Other_Apps   : n={orp['total']} delivered={orp['delivered']} v2027010101={orp['v_2027010101']} v2026101701={orp['v_2026101701']}"
    )
    print("BI_RU_HEALTH (15m / 60m):")
    for r in m["bi_rows"]:
        print(f"  {r[0]:15s}: 15m={r[2]}% (N={r[1]}, avg={r[3]}ms) | 60m={r[5]}% (N={r[4]}, avg={r[6]}ms)")

    vms = list_all_fleet_vms()
    ips = [v["ip"] for v in vms]
    probed = ssh_err = srv_g80 = srv_z_match = 0
    g80_tot = g80_lh = g80_dir = cf80_tot = z_match_hits = 0
    z_matched_ips = set()
    all_g80_ips = set()

    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        futs = [ex.submit(scan_edge_host, ip, m["since_edge"]) for ip in ips]
        for fut in concurrent.futures.as_completed(futs):
            _ip, ok, d = fut.result()
            if not ok or not d:
                ssh_err += 1
                continue
            probed += 1
            cf80_tot += d["cf80"]
            hits = d["g80"]
            if hits:
                srv_g80 += 1
                matched_here = False
                for src, outb in hits:
                    g80_tot += 1
                    if outb == "localhttp":
                        g80_lh += 1
                    else:
                        g80_dir += 1
                    if src:
                        all_g80_ips.add(src)
                    if src in z_ips:
                        z_match_hits += 1
                        z_matched_ips.add(src)
                        matched_here = True
                if matched_here:
                    srv_z_match += 1

    tot = g80_tot + cf80_tot
    share = (100.0 * g80_tot / tot) if tot else 0.0
    print(
        f"EDGE_201 (last {args.window_min}m, probed={probed}/{len(ips)}, err={ssh_err}): "
        f"gstatic:80={g80_tot:,} (localhttp={g80_lh:,}, direct={g80_dir:,}) | cf:80={cf80_tot:,} | share={share:.2f}% | "
        f"srvs_g80={srv_g80}/{probed} | ZASLON_EXACT_MATCH: hits={z_match_hits:,} across {srv_z_match} srvs "
        f"(matched_ips={len(z_matched_ips)}/{len(z_ips)}, all_g80_ips={len(all_g80_ips)})"
    )


if __name__ == "__main__":
    main()
