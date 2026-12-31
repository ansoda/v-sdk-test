#!/usr/bin/env python3
"""Verify short-window `ping_target=http://www.gstatic.com/generate_204` delivery (v2027010101):
  Proof A: Check 47.77.226.229 ascendup_access_rpc.log for:
           (1) delivered LineConfig during the 8s window,
           (2) subsequent client requests reporting `line_config.version == 2027010101` (proves app cold-started cleanly!).
  Proof B: Parallel scan of /var/log/sirius/sirius.log across all 201 edge VMs after window_start for
           `--> www.gstatic.com:80`, cross-matched against the exact client IP cohort from the 8s window.

Security: NEVER prints raw device_uuid, secrets, keys, or tokens.
"""
import concurrent.futures
import json
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import kaopu_common as C
from rollout_gstatic_local_http import list_all_fleet_vms

COHORT_REMOTE = "/tmp/gstatic_ping_cohort_20270101.json"
JUMP_FALLBACK = "root@109.64.216.215"


def check_ascendup_rpc_and_load_cohort():
    script = f"""
import json, os, re

cohort = json.load(open({COHORT_REMOTE!r}))
t_start = cohort["window_start"]
t_end = cohort["window_end"]

delivered_in_win = 0
restarted_with_new_ver = 0
restarted_ips = set()
restarted_uuids_hashed = set()
sample_restarted_ts = []

rpc_log = "/var/log/ascendup/ascendup_access_rpc.log"
if os.path.exists(rpc_log):
    with open(rpc_log, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        sz = f.tell()
        f.seek(max(0, sz - 60 * 1024 * 1024))
        if sz > 60 * 1024 * 1024:
            f.readline()
        for ln in f:
            ts = ln[:23]
            if ts < t_start:
                continue
            if "InitService" not in ln:
                continue
            if ts <= t_end and '"LineConfig"' in ln and '"bytes_len":0' not in ln:
                delivered_in_win += 1
            if ts > t_end and "2027010101" in ln:
                restarted_with_new_ver += 1
                if len(sample_restarted_ts) < 5:
                    sample_restarted_ts.append(ts)
                m = re.search(r'"X-Forwarded-For":\\["([^",\\]]+)', ln)
                if m:
                    restarted_ips.add(m.group(1).strip())
                mu = re.search(r'"Device_uuid":\\["([^"\\]]+)', ln)
                if mu:
                    import hashlib
                    restarted_uuids_hashed.add(hashlib.sha256(mu.group(1).encode()).hexdigest()[:12])

print(json.dumps({{
    "cohort": cohort,
    "rpc_delivered_in_win_sampled": delivered_in_win,
    "rpc_coldstart_2027010101_sampled": restarted_with_new_ver,
    "rpc_coldstart_unique_uuids_sampled": len(restarted_uuids_hashed),
    "rpc_coldstart_ips_sampled": sorted(restarted_ips)[:20],
    "rpc_coldstart_sample_ts": sample_restarted_ts,
}}))
"""
    p = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", C.BASTION_HOST, "python3 -"],
        input=script,
        capture_output=True,
        text=True,
        timeout=45,
    )
    if p.returncode != 0:
        raise RuntimeError(f"Bastion check failed: {p.stderr or p.stdout}")
    return json.loads(p.stdout.strip())


def scan_edge_host(ip, since_ts):
    """Scan tail of /var/log/sirius/sirius.log on one edge VM for `--> www.gstatic.com:80` after since_ts."""
    # sirius.log timestamp looks like: `+0800 2027-01-01 01:53:12 INFO ... --> www.gstatic.com:80 ...`
    since_core = since_ts[:19]  # YYYY-MM-DD HH:MM:SS
    remote_py = f"""
import json, os, re
p = "/var/log/sirius/sirius.log"
if not os.path.exists(p):
    print(json.dumps({{"ok": True, "hits": []}}))
    raise SystemExit(0)
since = {since_core!r}
hits = []
with open(p, "r", encoding="utf-8", errors="ignore") as f:
    f.seek(0, os.SEEK_END)
    sz = f.tell()
    f.seek(max(0, sz - 40 * 1024 * 1024))
    if sz > 40 * 1024 * 1024:
        f.readline()
    for ln in f:
        if "--> www.gstatic.com:80 " not in ln:
            continue
        # timestamp starts at index 6 after "+0800 "
        m_ts = re.search(r"(\\d{{4}}-\\d{{2}}-\\d{{2}} \\d{{2}}:\\d{{2}}:\\d{{2}})", ln[:35])
        ts = m_ts.group(1) if m_ts else ""
        if ts and ts < since:
            continue
        m_ip = re.search(r"\\[TCP\\] ([0-9a-fA-F.:]+):\\d+ --> www\\.gstatic\\.com:80", ln)
        src = m_ip.group(1) if m_ip else ""
        if src == "127.0.0.1":
            continue
        outb = "localhttp" if "sirius_local_http" in ln else ("direct" if "direct[direct]" in ln else "other")
        hits.append([ts, src, outb])
print(json.dumps({{"ok": True, "hits": hits}}))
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
                d = json.loads(p.stdout.strip())
                return ip, True, d.get("hits", [])
        except Exception:
            continue
    return ip, False, []


def main():
    print(f"=== GSTATIC PING_TARGET COHORT VERIFICATION @ {C.cst_now()} ===")
    res = check_ascendup_rpc_and_load_cohort()
    cohort = res["cohort"]
    cohort_ips = set(cohort["unique_ips"])
    print(
        f"WINDOW: {cohort['window_start']} .. {cohort['window_end']} | "
        f"cohort_uuids={cohort['unique_uuid_hashes']} cohort_ips={len(cohort_ips)}"
    )
    print(
        f"PROOF_A (ascendup_access_rpc, 1/50 sampled): "
        f"delivered_in_win={res['rpc_delivered_in_win_sampled']} | "
        f"coldstart_2027010101={res['rpc_coldstart_2027010101_sampled']} "
        f"(unique_uuids={res['rpc_coldstart_unique_uuids_sampled']}, sample_ts={res['rpc_coldstart_sample_ts']})"
    )

    vms = list_all_fleet_vms()
    ips = [v["ip"] for v in vms]
    probed = 0
    ssh_err = 0
    total_hits = 0
    matched_hits = 0
    servers_with_hits = 0
    servers_with_matched = 0
    all_src_ips = set()
    matched_src_ips = set()
    by_outb = {"localhttp": 0, "direct": 0, "other": 0}
    matched_examples = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        futs = [ex.submit(scan_edge_host, ip, cohort["window_start"]) for ip in ips]
        for fut in concurrent.futures.as_completed(futs):
            srv_ip, ok, hits = fut.result()
            if not ok:
                ssh_err += 1
                continue
            probed += 1
            if hits:
                servers_with_hits += 1
                srv_matched = False
                for ts, src, outb in hits:
                    total_hits += 1
                    by_outb[outb] = by_outb.get(outb, 0) + 1
                    if src:
                        all_src_ips.add(src)
                    if src in cohort_ips:
                        matched_hits += 1
                        matched_src_ips.add(src)
                        srv_matched = True
                        if len(matched_examples) < 10:
                            matched_examples.append((ts, srv_ip, src, outb))
                if srv_matched:
                    servers_with_matched += 1

    print(
        f"PROOF_B (201 edge servers): probed={probed}/{len(ips)} ssh_err={ssh_err} | "
        f"total_gstatic80_hits={total_hits} across {servers_with_hits} servers (unique_client_ips={len(all_src_ips)}) | "
        f"COHORT_EXACT_MATCH: hits={matched_hits} across {servers_with_matched} servers (matched_cohort_ips={len(matched_src_ips)}/{len(cohort_ips)}) | "
        f"outbounds={by_outb}"
    )
    if matched_examples:
        print("SAMPLE_COHORT_MATCHES:")
        for ts, srv_ip, src, outb in sorted(matched_examples)[:8]:
            print(f"  {ts} server={srv_ip} client_ip={src} outbound={outb}")


if __name__ == "__main__":
    main()
