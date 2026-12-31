#!/usr/bin/env python3
"""Track rising adoption ratio of `ping_target=http://www.gstatic.com/generate_204` (v2027010101):
  1. Edge-server probe share (last N minutes across all 201 VMs):
     `www.gstatic.com:80` vs `cp.cloudflare.com:80` (and localhttp vs direct split).
  2. AscendUp `ascendup_access_rpc.log` (last N minutes, 1/50 sampled):
     client-reported `line_config.version` distribution (`2027010101` vs `2026101701` vs other).
  3. Appends time-series snapshot to state/gstatic_adoption_history.json for trend comparison.

Security: NEVER prints raw UUID, secrets, keys, or tokens.
"""
import argparse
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

HIST_PATH = os.path.join(os.path.dirname(SCRIPT_DIR), "state", "gstatic_adoption_history.json")
JUMP_FALLBACKS = (
    "root@109.64.216.215",
    "root@79.183.217.23",
    "root@79.183.217.33",
    "root@109.64.216.19",
)


def check_ascendup_versions(window_min):
    since_dt = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))) - datetime.timedelta(minutes=window_min)
    since_s = since_dt.strftime("%Y-%m-%d %H:%M:%S")
    script = f"""
import json, os, re
since = {since_s!r}
vers = {{}}
total = 0
delivered = 0
p = "/var/log/ascendup/ascendup_access_rpc.log"
if os.path.exists(p):
    with open(p, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        sz = f.tell()
        f.seek(max(0, sz - 50 * 1024 * 1024))
        if sz > 50 * 1024 * 1024:
            f.readline()
        for ln in f:
            if ln[:19] < since or "InitService" not in ln:
                continue
            total += 1
            if '"LineConfig":{{"len":0' not in ln and '"LineConfig"' in ln:
                delivered += 1
            m = re.search(r'"line_config":\\{{[^}}]*?"version":(\\d+)', ln)
            v = m.group(1) if m else "none_or_0"
            vers[v] = vers.get(v, 0) + 1
print(json.dumps({{"since": since, "total_rpc_sampled": total, "delivered_sampled": delivered, "versions": vers}}))
"""
    p = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", C.BASTION_HOST, "python3 -"],
        input=script,
        capture_output=True,
        text=True,
        timeout=45,
    )
    if p.returncode != 0:
        raise RuntimeError(f"Bastion rpc check failed: {p.stderr or p.stdout}")
    return json.loads(p.stdout.strip())


def scan_edge_ratio(ip, since_core):
    remote_py = f"""
import json, os, re
p = "/var/log/sirius/sirius.log"
if not os.path.exists(p):
    print(json.dumps({{"g80": 0, "g80_lh": 0, "g80_dir": 0, "cf80": 0}}))
    raise SystemExit(0)
since = {since_core!r}
g80 = g80_lh = g80_dir = cf80 = 0
with open(p, "r", encoding="utf-8", errors="ignore") as f:
    f.seek(0, os.SEEK_END)
    sz = f.tell()
    f.seek(max(0, sz - 25 * 1024 * 1024))
    if sz > 25 * 1024 * 1024:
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
        if is_g:
            g80 += 1
            if "sirius_local_http" in ln:
                g80_lh += 1
            else:
                g80_dir += 1
        elif is_c:
            cf80 += 1
print(json.dumps({{"g80": g80, "g80_lh": g80_lh, "g80_dir": g80_dir, "cf80": cf80}}))
"""
    base_opts = [
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=8",
    ]
    jump = JUMP_FALLBACKS[hash(ip) % len(JUMP_FALLBACKS)]
    attempts = [None] + ([jump] if f"root@{ip}" != jump else [])
    for jump in attempts:
        cmd = ["ssh"] + base_opts
        if jump:
            pc = f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=8 -W %h:%p {jump}"
            cmd += ["-o", f"ProxyCommand={pc}"]
        cmd += [f"root@{ip}", "python3 -"]
        try:
            p = subprocess.run(cmd, input=remote_py, capture_output=True, text=True, timeout=22)
            if p.returncode == 0 and p.stdout.strip():
                return ip, True, json.loads(p.stdout.strip())
        except Exception:
            continue
    return ip, False, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--window-min", type=int, default=5, help="Lookback window in minutes (default 5)")
    ap.add_argument("--include-zenlayer", action="store_true", help="Also SSH Zenlayer 80 VMs (silent on INFO router logs)")
    args = ap.parse_args()

    now_cst = C.cst_now()
    since_dt = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))) - datetime.timedelta(minutes=args.window_min)
    since_core = since_dt.strftime("%Y-%m-%d %H:%M:%S")

    rpc = check_ascendup_versions(args.window_min)
    vms = list_all_fleet_vms()
    ips = [v["ip"] for v in vms if args.include_zenlayer or v.get("cloud") != "zenlayer"]

    probed = ssh_err = srv_with_g80 = 0
    g80 = g80_lh = g80_dir = cf80 = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        futs = [ex.submit(scan_edge_ratio, ip, since_core) for ip in ips]
        for fut in concurrent.futures.as_completed(futs):
            _ip, ok, d = fut.result()
            if not ok or not d:
                ssh_err += 1
                continue
            probed += 1
            if d["g80"] > 0:
                srv_with_g80 += 1
            g80 += d["g80"]
            g80_lh += d["g80_lh"]
            g80_dir += d["g80_dir"]
            cf80 += d["cf80"]

    tot = g80 + cf80
    g_pct = (100.0 * g80 / tot) if tot else 0.0
    v_new = rpc["versions"].get("2027010101", 0)
    v_old = rpc["versions"].get("2026101701", 0)
    v_tot = rpc["total_rpc_sampled"]
    v_pct = (100.0 * v_new / v_tot) if v_tot else 0.0

    snap = {
        "ts": now_cst,
        "window_min": args.window_min,
        "probed": probed,
        "total_vms": len(ips),
        "srv_with_g80": srv_with_g80,
        "g80": g80,
        "g80_localhttp": g80_lh,
        "g80_direct": g80_dir,
        "cf80": cf80,
        "gstatic_share_pct": round(g_pct, 2),
        "rpc_sampled_total": v_tot,
        "rpc_v2027010101": v_new,
        "rpc_v2026101701": v_old,
        "rpc_new_ver_pct": round(v_pct, 2),
    }
    hist = []
    if os.path.exists(HIST_PATH):
        try:
            hist = json.load(open(HIST_PATH, encoding="utf-8"))
        except Exception:
            hist = []
    hist.append(snap)
    C.atomic_write_json(HIST_PATH, hist[-50:])

    print(f"=== GSTATIC ADOPTION SNAPSHOT @ {now_cst} (last {args.window_min}m) ===")
    print(
        f"EDGE_201 (probed={probed}/{len(ips)}, err={ssh_err}): "
        f"gstatic:80={g80:,} (localhttp={g80_lh:,}, direct={g80_dir:,}) | "
        f"cf:80={cf80:,} | GSTATIC_SHARE={g_pct:.2f}% | servers_seeing_g80={srv_with_g80}/{probed}"
    )
    print(
        f"ASCENDUP_RPC (1/50 sampled, n={v_tot}): "
        f"v2027010101={v_new} ({v_pct:.2f}%) | v2026101701={v_old} | "
        f"delivered_in_win={rpc['delivered_sampled']}"
    )
    if len(hist) >= 2:
        print("TREND (recent snapshots):")
        for h in hist[-6:]:
            print(
                f"  {h['ts']} | gstatic_share={h['gstatic_share_pct']:5.2f}% "
                f"(g80={h['g80']:,}, cf80={h['cf80']:,}, srvs={h['srv_with_g80']}/{h['probed']}) | "
                f"rpc_2027010101={h['rpc_new_ver_pct']:5.2f}% ({h['rpc_v2027010101']}/{h['rpc_sampled_total']})"
            )


if __name__ == "__main__":
    main()
