#!/usr/bin/env python3
"""Scan all active Kaopu Cloud VMs / EIPs (FRA + MRS) for Russia TSPU ~16KB TCP truncation /
disconnection using two complementary signals:
  1. Real-time Linux kernel TCP stack (`ss -tin`) on each VM, grouped by (local_ip, local_port):
     - Active stalled ESTAB sockets (`retrans > 0` or `rto>=1000 & unacked>0` or `unacked>0 & lastrcv>5000`)
     - Stalled FIN-WAIT-1/LAST-ACK teardowns with `bytes_acked < 16384` (catches protocols like Vision
       where sing-box closes stalled handshakes quickly so connections pile up in FIN-WAIT-1 instead of ESTAB)
     - `<16KB` stalled share (`ESTAB`-only and `ESTAB+FIN` combined), `12-22KB` `bytes_sent` stall share,
       `MSS <= 128` MTU-probing collapse share, and `>100KB` long-flow survival share.
  2. BI TiDB `traffic_rollup` (grain=1, last 60m) per-connection average bytes (`KB/conn`), which
     also catches active TCP RST / fast-disconnect 16KB cutoffs that leave few lingering sockets.

Persists per-EIP consecutive-round streak state in `state/scan_16kb_stall_state.json` (skip with `--no-state`).
Self-contained inside `docs/tasks/节点巡检与自动处置/` with zero third-party dependencies.
"""
import argparse
import concurrent.futures
import json
import math
import os
import subprocess
import sys
import time

import kaopu_common as C

STATE_PATH = os.path.join(C.STATE_DIR, "scan_16kb_stall_state.json")

# Remote kernel ss -tin parser (runs inside each VM via python3 stdin)
REMOTE_PY = r"""
import re, subprocess, sys
from collections import defaultdict

ports = [p for p in sys.argv[1:] if p.isdigit()]
if not ports:
    sys.exit(0)
if len(ports) == 1:
    flt = f"sport = :{ports[0]}"
else:
    flt = "( " + " or ".join(f"sport = :{p}" for p in ports) + " )"

out = subprocess.check_output(["ss", "-tin", flt], text=True, stderr=subprocess.DEVNULL)
lines = out.splitlines()
# stats[(lip, lport)] = [
#   0:estab, 1:stl, 2:lt16k, 3:bs12_22, 4:mss128, 5:gt100k,
#   6:fin_tot, 7:fin_stl_lt16k, 8:fin_stl_gt16k, 9:est_lt16k,
#   10:uniq_lt16k_ips, 11:uniq_lt16k_p24, 12:top1_p24_cnt, 13:top1_ip_cnt,
#   14:h_0, 15:h_4k, 16:h_12k, 17:h_16k, 18:h_32k, 19:h_100k, 20:h_gt100k
# ]
stats = defaultdict(lambda: [0] * 21)
peer_ips = defaultdict(lambda: defaultdict(int))
peer_p24s = defaultdict(lambda: defaultdict(int))

re_ba = re.compile(r"bytes_acked:(\d+)")
re_bs = re.compile(r"bytes_sent:(\d+)")
re_rt = re.compile(r"retrans:(\d+)/(\d+)")
re_un = re.compile(r"unacked:(\d+)")
re_rto = re.compile(r"rto:(\d+)")
re_lr = re.compile(r"lastrcv:(\d+)")
re_mss = re.compile(r"mss:(\d+)")

def parse_addr(tok):
    if ":" in tok:
        ip, port = tok.rsplit(":", 1)
        ip = ip.strip("[]")
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        return ip, port
    return "?", "0"

def peer_p24(ip):
    if "." in ip:
        ps = ip.split(".")
        if len(ps) == 4:
            return ".".join(ps[:3])
    if ":" in ip:
        return ":".join(ip.split(":")[:4])
    return ip

i = 0
n = len(lines)
while i < n:
    ln = lines[i]
    parts = ln.split()
    if parts and parts[0] in ("ESTAB", "FIN-WAIT-1", "LAST-ACK"):
        st = parts[0]
        local = parts[3] if len(parts) >= 5 else ""
        peer = parts[4] if len(parts) >= 5 else ""
        lip, lport = parse_addr(local)
        info = lines[i + 1] if (i + 1 < n and lines[i + 1].startswith("\t")) else ""
        key = (lip, lport)
        s = stats[key]

        m_ba = re_ba.search(info)
        ba = int(m_ba.group(1)) if m_ba else 0
        m_rt = re_rt.search(info)
        m_un = re_un.search(info)
        m_rto = re_rto.search(info)
        m_mss = re_mss.search(info)
        rc = int(m_rt.group(1)) if m_rt else 0
        un = int(m_un.group(1)) if m_un else 0
        rto = int(m_rto.group(1)) if m_rto else 200
        mss = int(m_mss.group(1)) if m_mss else 1400

        if st != "ESTAB":
            s[6] += 1
            if (rc > 0) or (rto >= 1000 and un > 0) or (mss <= 128):
                if ba < 16384:
                    s[7] += 1
                    pip, _ = parse_addr(peer)
                    if pip != "?":
                        peer_ips[key][pip] += 1
                        peer_p24s[key][peer_p24(pip)] += 1
                else:
                    s[8] += 1
            i += 2 if info else 1
            continue

        s[0] += 1
        if ba < 16384:
            s[9] += 1
        elif ba >= 102400:
            s[5] += 1

        m_lr = re_lr.search(info)
        lr = int(m_lr.group(1)) if m_lr else 0

        if (rc > 0) or (rto >= 1000 and un > 0) or (un > 0 and lr > 5000):
            s[1] += 1
            if ba < 16384:
                s[2] += 1
                pip, _ = parse_addr(peer)
                if pip != "?":
                    peer_ips[key][pip] += 1
                    peer_p24s[key][peer_p24(pip)] += 1
                if ba == 0:
                    s[14] += 1
                elif ba < 4096:
                    s[15] += 1
                elif ba < 12288:
                    s[16] += 1
                else:
                    s[17] += 1
            elif ba < 32768:
                s[18] += 1
            elif ba < 102400:
                s[19] += 1
            else:
                s[20] += 1
            m_bs = re_bs.search(info)
            bs = int(m_bs.group(1)) if m_bs else ba
            if ba < 17408 and 12288 <= bs <= 22528:
                s[3] += 1
            if ba < 16384 and mss <= 128:
                s[4] += 1
        i += 2 if info else 1
    else:
        i += 1

for key, s in sorted(stats.items()):
    ips_d = peer_ips[key]
    p24_d = peer_p24s[key]
    s[10] = len(ips_d)
    s[11] = len(p24_d)
    s[12] = max(p24_d.values()) if p24_d else 0
    s[13] = max(ips_d.values()) if ips_d else 0
    print(key[0], key[1], " ".join(map(str, s)))
"""


def pct_val(vals, p):
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, math.ceil(len(s) * p / 100.0) - 1))
    return s[idx]


def median_val(vals):
    if not vals:
        return 0.0
    s = sorted(vals)
    m = len(s) // 2
    if len(s) % 2 == 1:
        return s[m]
    return (s[m - 1] + s[m]) / 2.0


def load_vms(filter_ips=None):
    """Group active allocations by unique VM (instance_id), retaining all EIPs and ports per VM."""
    by_vm = {}
    for fn, path in C.iter_registry_files(active_only=True):
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        cidr = d.get("cidr") or (
            fn.replace("allocated_", "").replace(".json", "").replace("_", ".") + ".0/24"
        )
        reg_region = d.get("region_code") or C.REGION
        for a in d.get("active_allocations", []):
            ip = a.get("ip") or a.get("eip_address") or a.get("public_ip")
            if not ip:
                continue
            iid = a.get("instance_id") or ip
            bind = (a.get("bind_level") or "MAIN").upper()
            port = int(a.get("port") or 2083)
            region = a.get("region_code") or reg_region
            vm = by_vm.setdefault(
                iid,
                {
                    "instance_id": iid,
                    "instance_name": a.get("instance_name") or "-",
                    "region": region,
                    "cidr": cidr,
                    "main_ip": None,
                    "eips": [],
                },
            )
            vm["eips"].append(
                {
                    "ip": ip,
                    "port": port,
                    "bind": bind,
                    "cidr": cidr,
                    "region": region,
                }
            )
            if bind != "SECONDARY":
                vm["main_ip"] = ip

    vms = []
    for vm in by_vm.values():
        if not vm["main_ip"]:
            vm["main_ip"] = vm["eips"][0]["ip"]
        if filter_ips:
            matched = [e for e in vm["eips"] if e["ip"] in filter_ips]
            if not matched:
                continue
            vm = dict(vm)
            vm["eips"] = matched
        vms.append(vm)
    vms.sort(key=lambda x: (x["region"], C.ip_sort_key(x["main_ip"])))
    return vms


def probe_vm(vm):
    ip = vm["main_ip"]
    ports = sorted({str(e["port"]) for e in vm["eips"]})
    last_err = None
    for attempt in range(2):
        try:
            p = subprocess.run(
                [
                    "ssh",
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=6",
                    "-o", "StrictHostKeyChecking=no",
                    "-o", "UserKnownHostsFile=/dev/null",
                    "-o", "LogLevel=ERROR",
                    f"root@{ip}",
                    "python3", "-",
                    *ports,
                ],
                input=REMOTE_PY,
                capture_output=True,
                text=True,
                timeout=13,
            )
            if p.returncode == 0:
                parsed = {}
                for ln in p.stdout.splitlines():
                    ps = ln.split()
                    if len(ps) == 23:
                        parsed[(ps[0], int(ps[1]))] = list(map(int, ps[2:]))
                return vm, parsed, None
            last_err = (p.stderr or p.stdout or f"rc={p.returncode}").strip().splitlines()[-1][:80]
        except Exception as e:
            last_err = str(e)[:80]
        if attempt == 0:
            time.sleep(1.0)
    return vm, None, last_err or "SSH_FAILED"


def query_bi_kb_per_conn(ips):
    """Query last 60m traffic_rollup (grain=1) bytes & new_conns per active EIP."""
    if not ips:
        return {}, None
    ips_sql = ",".join(f"'{ip}'" for ip in sorted(ips))
    body = f"""
print("===KB_PER_CONN_1H===")
print(q_raw('''
SELECT server,
       COALESCE(SUM(upload_bytes + download_bytes), 0) AS tot_b,
       COALESCE(SUM(new_conns), 0) AS new_c
FROM traffic_rollup FORCE INDEX (idx_prune)
WHERE grain=1 AND traffic_scope='node'
  AND bucket_ts >= UNIX_TIMESTAMP() - 3600
  AND server IN ({ips_sql})
GROUP BY server;
'''), end="")
"""
    try:
        out = C.run_bastion_bi_script(body, timeout=40, retries=3, expect_substr="===KB_PER_CONN_1H===")
        res = {}
        for ln in out.splitlines():
            if not ln or ln.startswith("==="):
                continue
            ps = ln.split("\t")
            if len(ps) >= 3:
                srv = ps[0]
                tot_b = int(ps[1] or 0)
                new_c = int(ps[2] or 0)
                kb_c = (tot_b / new_c / 1024.0) if new_c > 0 else None
                res[srv] = {"tot_b": tot_b, "new_c": new_c, "kb_per_c": kb_c}
        return res, None
    except Exception as e:
        return {}, str(e)[:100]


def classify_eip(r, fra_med_kb):
    """Distinguish genuine Russia TSPU 16KB throttling from normal user closes, single broken
    client/NAT floods, or byte-agnostic general host/network congestion.

    Returns (status, low_kb, verdict):
      - CRIT_16K          -> TSPU_16KB_LIKELY (increments crit_streak)
      - WARN_16K          -> WATCH_16KB_EARLY / WATCH_BORDERLINE / WATCH_LOW_KB_SHORT_FLOW
      - WARN_0B_NOISE     -> NON_TSPU_0B_HANDSHAKE_NOISE (clears crit_streak, never auto-swaps)
      - WARN_CLIENT_CONC  -> NON_TSPU_CLIENT_CONC (clears crit_streak, never auto-swaps)
      - WARN_CONGESTION   -> NON_TSPU_CONGESTION  (clears crit_streak, never auto-swaps)
      - OK                -> NORMAL_USER_TRAFFIC
    """
    tot_sock = r["estab"] + r["fin_tot"]
    lt16_pct = r["lt16k_pct"]
    all_lt16_pct = r["all_lt16k_pct"]
    peak_lt16 = max(lt16_pct, all_lt16_pct)
    lt16_of_stl = r["lt16k_of_stl"]
    all_lt16_of_stl = r["all_lt16k_of_stl"]
    peak_cliff = max(lt16_of_stl, all_lt16_of_stl)
    mss128_pct = r["mss128_pct"]
    bs16_pct = r["bs16_pct"]
    gt100k_pct = r["gt100k_pct"]
    kb_c = r["kb_per_c"]
    new_c = r["new_c"]
    h0 = r["hist"][0]
    ba0_share = 100.0 * h0 / max(r["lt16k"], 1)
    nz_lt16_pct = 100.0 * (max(r["lt16k"] - h0, 0) + r["fin_stl_lt16k"]) / max(tot_sock, 1)
    r["ba0_share"] = ba0_share
    r["nz_lt16_pct"] = nz_lt16_pct

    low_kb_thresh = min(100.0, fra_med_kb * 0.50) if (fra_med_kb and fra_med_kb > 0) else 100.0
    low_kb = bool(new_c >= 5000 and kb_c is not None and kb_c < low_kb_thresh)

    # Guard 1: Multi-user /24 peer dispersion (reject single buggy client / NAT / bot flood)
    lt16_tot = r["lt16k"] + r["fin_stl_lt16k"]
    min_p24 = min(15, max(8, int(lt16_tot * 0.25)))
    min_ips = min(20, max(10, int(lt16_tot * 0.30)))
    peer_dispersed = (
        r["uniq_lt16k_p24"] >= min_p24
        and r["uniq_lt16k_ips"] >= min_ips
        and r["top1_p24_pct"] < 35.0
        and r["top1_ip_pct"] < 20.0
    )

    # Guard 2: Byte-position cliff localization (<16KB stalls dominate vs byte-agnostic congestion)
    # Normalizes out flow-mix skew via cliff_ratio = (<16KB stall rate) / (>=16KB stall rate).
    # Healthy nodes & uniform packet loss have cliff_ratio ~0.4x-1.1x; TSPU 16KB wall has >=1.5x
    # (or total wall with est_gt16k < 30).
    fin_cliff = r["fin_stl_lt16k_pct"] >= 10.0 and r["fin_lt16k_of_fin_stl"] >= 70.0
    rate_cliff = (r["est_gt16k"] < 30) or (
        r["lt16k_rate"] >= max(r["gt16k_rate"] * 1.4, r["gt16k_rate"] + 5.0)
    )
    has_byte_cliff = (peak_cliff >= 65.0 and rate_cliff) or fin_cliff

    # Guard 3: Mechanical TSPU TCP fingerprint (never produced by normal clean user disconnects)
    has_tspu_fp = (
        mss128_pct >= 8.0
        or bs16_pct >= 1.5
        or fin_cliff
        or gt100k_pct < 6.0
        or low_kb
    )

    r["peer_dispersed"] = peer_dispersed
    r["has_byte_cliff"] = has_byte_cliff
    r["has_tspu_fp"] = has_tspu_fp

    # Guard 4: External 0-byte handshake-drop noise (e.g., Iran ISP 0B drops where bytes_acked==0
    # dominates >=70% of <16KB stalls, server sent 4-8KB without any 12-22KB wall, FIN cliff absent,
    # and per-conn KB remains healthy). Distinct from real Russia TSPU ~16KB mid-stream cutoff.
    is_0b_noise = (
        ba0_share >= 70.0
        and bs16_pct < 1.5
        and not fin_cliff
        and not low_kb
        and nz_lt16_pct < 8.0
    )
    r["is_0b_noise"] = is_0b_noise

    raw_crit_vol = tot_sock >= 150 and (
        peak_lt16 >= 25.0
        or (peak_lt16 >= 15.0 and (has_tspu_fp or peak_cliff >= 70.0))
    )
    if raw_crit_vol:
        if is_0b_noise:
            return "WARN_0B_NOISE", low_kb, "NON_TSPU_0B_HANDSHAKE_NOISE"
        if not peer_dispersed:
            return "WARN_CLIENT_CONC", low_kb, "NON_TSPU_CLIENT_CONC"
        if not has_byte_cliff:
            return "WARN_CONGESTION", low_kb, "NON_TSPU_CONGESTION"
        if peak_lt16 >= 25.0 and (has_tspu_fp or peak_cliff >= 75.0):
            return "CRIT_16K", low_kb, "TSPU_16KB_LIKELY"
        if peak_lt16 >= 15.0 and has_tspu_fp:
            return "CRIT_16K", low_kb, "TSPU_16KB_LIKELY"
        return "WARN_16K", low_kb, "WATCH_BORDERLINE"

    if tot_sock >= 100 and (peak_lt16 >= 12.0 or (bs16_pct >= 2.5 and lt16_pct >= 6.0)):
        if is_0b_noise:
            return "WARN_0B_NOISE", low_kb, "NON_TSPU_0B_HANDSHAKE_NOISE"
        if not peer_dispersed:
            return "WARN_CLIENT_CONC", low_kb, "NON_TSPU_CLIENT_CONC"
        if peak_lt16 >= 12.0 and not has_byte_cliff:
            return "WARN_CONGESTION", low_kb, "NON_TSPU_CONGESTION"
        return "WARN_16K", low_kb, "WATCH_16KB_EARLY"

    if low_kb and gt100k_pct < 5.0:
        return "WARN_16K", low_kb, "WATCH_LOW_KB_SHORT_FLOW"

    return "OK", low_kb, "NORMAL_USER_TRAFFIC"


def main():
    ap = argparse.ArgumentParser(description="Scan all Kaopu VMs/EIPs for 16KB TCP truncation/disconnection")
    ap.add_argument("ips", nargs="*", help="Optional subset of EIPs to scan (default: all active EIPs)")
    ap.add_argument("--no-bi", action="store_true", help="Skip BI traffic_rollup 1h KB/conn cross-check")
    ap.add_argument("--no-state", action="store_true", help="Do not update state/scan_16kb_stall_state.json")
    ap.add_argument("--forensics", action="store_true", help="Print per-IP byte-acked histogram, peer spread & TSPU vs Normal attribution")
    ap.add_argument("--workers", type=int, default=20, help="SSH thread concurrency (default 20)")
    args = ap.parse_args()

    t0 = time.monotonic()
    filter_ips = set(args.ips) if args.ips else None
    vms = load_vms(filter_ips=filter_ips)
    if not vms:
        print("ERROR: no matching active VMs found in state/allocated_*.json", file=sys.stderr)
        sys.exit(1)

    all_ips = [e["ip"] for vm in vms for e in vm["eips"]]

    bi_map = {}
    bi_err = None
    ssh_errs = []
    rows = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers + 1) as ex:
        bi_fut = None if args.no_bi else ex.submit(query_bi_kb_per_conn, all_ips)
        ssh_futs = [ex.submit(probe_vm, vm) for vm in vms]

        for fut in concurrent.futures.as_completed(ssh_futs):
            vm, parsed, err = fut.result()
            if err:
                ssh_errs.append((vm["main_ip"], vm["region"], err))
                continue
            for e in vm["eips"]:
                ip = e["ip"]
                port = e["port"]
                s = parsed.get((ip, port), [0] * 21)
                (
                    est, stl, lt16, bs16, m128, gt100,
                    fin_tot, fin_stl_lt16, fin_stl_gt16, est_lt16,
                    u_ips, u_p24, t1_p24, t1_ip,
                    h0, h4k, h12k, h16k, h32k, h100k, hgt100k,
                ) = s
                tot_sock = est + fin_tot
                est_gt16 = max(est - est_lt16, 0)
                stl_gt16 = max(stl - lt16, 0)
                lt16_tot = lt16 + fin_stl_lt16
                fin_stl_tot = fin_stl_lt16 + fin_stl_gt16
                stl_all = stl + fin_stl_tot
                rows.append({
                    "region": e["region"],
                    "cidr": e["cidr"],
                    "ip": ip,
                    "port": port,
                    "bind": e["bind"],
                    "inst": vm["instance_name"],
                    "estab": est,
                    "stl": stl,
                    "lt16k": lt16,
                    "bs12_22": bs16,
                    "mss128": m128,
                    "gt100k": gt100,
                    "fin_tot": fin_tot,
                    "fin_stl_lt16k": fin_stl_lt16,
                    "fin_stl_gt16k": fin_stl_gt16,
                    "est_lt16k": est_lt16,
                    "est_gt16k": est_gt16,
                    "stl_gt16k": stl_gt16,
                    "uniq_lt16k_ips": u_ips,
                    "uniq_lt16k_p24": u_p24,
                    "top1_p24_cnt": t1_p24,
                    "top1_ip_cnt": t1_ip,
                    "top1_p24_pct": 100.0 * t1_p24 / max(lt16_tot, 1),
                    "top1_ip_pct": 100.0 * t1_ip / max(lt16_tot, 1),
                    "hist": (h0, h4k, h12k, h16k, h32k, h100k, hgt100k),
                    "stl_pct": 100.0 * stl / max(est, 1),
                    "lt16k_pct": 100.0 * lt16 / max(est, 1),
                    "lt16k_rate": 100.0 * lt16 / max(est_lt16, 1),
                    "gt16k_rate": 100.0 * stl_gt16 / max(est_gt16, 1),
                    "fin_stl_lt16k_pct": 100.0 * fin_stl_lt16 / max(tot_sock, 1),
                    "fin_lt16k_of_fin_stl": 100.0 * fin_stl_lt16 / max(fin_stl_tot, 1),
                    "all_lt16k_pct": 100.0 * lt16_tot / max(tot_sock, 1),
                    "lt16k_of_stl": 100.0 * lt16 / max(stl, 1),
                    "all_lt16k_of_stl": 100.0 * lt16_tot / max(stl_all, 1),
                    "bs16_pct": 100.0 * bs16 / max(est, 1),
                    "mss128_pct": 100.0 * m128 / max(est, 1),
                    "gt100k_pct": 100.0 * gt100 / max(est, 1),
                    "kb_per_c": None,
                    "new_c": 0,
                })

        if bi_fut is not None:
            bi_map, bi_err = bi_fut.result()

    for r in rows:
        b = bi_map.get(r["ip"])
        if b:
            r["kb_per_c"] = b["kb_per_c"]
            r["new_c"] = b["new_c"]

    fra_kbs = [
        r["kb_per_c"]
        for r in rows
        if r["region"] == "ger-frankfurt-1" and r["new_c"] >= 5000 and r["kb_per_c"] is not None
    ]
    fra_med_kb = median_val(fra_kbs) if fra_kbs else 0.0

    # Load / update persistent consecutive-round streak state (full fleet runs only)
    update_state = (not args.no_state) and (not filter_ips)
    state = {"round": 0, "crit_streak": {}, "warn_streak": {}}
    if os.path.exists(STATE_PATH):
        try:
            with open(STATE_PATH, encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                state.update(loaded)
        except Exception:
            pass
    crit_streak = dict(state.get("crit_streak") or {})
    warn_streak = dict(state.get("warn_streak") or {})

    for r in rows:
        st, low_kb, verdict = classify_eip(r, fra_med_kb)
        r["status"] = st
        r["low_kb"] = low_kb
        r["verdict"] = verdict
        ip = r["ip"]
        if update_state:
            if st == "CRIT_16K":
                crit_streak[ip] = crit_streak.get(ip, 0) + 1
                warn_streak[ip] = warn_streak.get(ip, 0) + 1
            elif st == "WARN_16K":
                crit_streak.pop(ip, None)
                warn_streak[ip] = warn_streak.get(ip, 0) + 1
            else:
                # OK, WARN_CLIENT_CONC, WARN_CONGESTION never increment TSPU crit_streak
                crit_streak.pop(ip, None)
                warn_streak.pop(ip, None)
        r["crit_streak"] = crit_streak.get(ip, 0)
        r["warn_streak"] = warn_streak.get(ip, 0)

    if update_state:
        active_set = set(all_ips)
        crit_streak = {k: v for k, v in crit_streak.items() if k in active_set}
        warn_streak = {k: v for k, v in warn_streak.items() if k in active_set}
        state["round"] = int(state.get("round") or 0) + 1
        state["updated_at"] = C.cst_now()
        state["crit_streak"] = crit_streak
        state["warn_streak"] = warn_streak
        C.atomic_write_json(STATE_PATH, state)

    elapsed = time.monotonic() - t0
    vms_ok = len(vms) - len(ssh_errs)
    print(
        f"=== KAOPU {len(vms)}-VM / {len(all_ips)}-EIP 16KB TRUNCATION SCAN "
        f"(probed={vms_ok}/{len(vms)}, eips={len(rows)}/{len(all_ips)}, elapsed={elapsed:.1f}s) @ {C.cst_now()} ==="
    )
    if bi_err:
        print(f"  [WARN] BI traffic_rollup KB/conn unavailable: {bi_err}")

    for reg in sorted({r["region"] for r in rows}):
        rr = [r for r in rows if r["region"] == reg]
        lt16_vals = [r["lt16k_pct"] for r in rr]
        all16_vals = [r["all_lt16k_pct"] for r in rr]
        gt100_vals = [r["gt100k_pct"] for r in rr]
        kb_vals = [r["kb_per_c"] for r in rr if r["kb_per_c"] is not None and r["new_c"] >= 1000]
        c_warn = sum(1 for r in rr if r["status"] == "WARN_16K")
        c_crit = sum(1 for r in rr if r["status"] == "CRIT_16K")
        c_conf = sum(1 for r in rr if r["status"] == "CRIT_16K" and r["crit_streak"] >= 2)
        c_non_tspu = sum(1 for r in rr if r["status"] in ("WARN_CLIENT_CONC", "WARN_CONGESTION", "WARN_0B_NOISE"))
        c_0b = sum(1 for r in rr if r["status"] == "WARN_0B_NOISE")
        kb_str = (
            f"KB/c med={median_val(kb_vals):5.1f} min={min(kb_vals):5.1f}"
            if kb_vals
            else "KB/c n/a"
        )
        print(
            f"  {reg:<16s} eips={len(rr):2d} | <16k(est/all) med={median_val(lt16_vals):4.2f}%/{median_val(all16_vals):4.2f}% "
            f"p90={pct_val(all16_vals,90):4.2f}% max={max(all16_vals):5.2f}% | "
            f">100k med={median_val(gt100_vals):4.1f}% | {kb_str} | "
            f"CRIT={c_crit}(conf>=2:{c_conf}) WARN={c_warn} NON_TSPU={c_non_tspu}(0B:{c_0b})"
        )

    def fmt_row(r):
        kb_s = f"{r['kb_per_c']:5.1f}" if r["kb_per_c"] is not None else "  n/a"
        flag = "CONFIRMED_16K" if (r["status"] == "CRIT_16K" and r["crit_streak"] >= 2) else r["status"]
        if r["low_kb"]:
            flag += "+LOW_KB"
        return (
            f"  {r['ip']:<15s}:{r['port']:<4d} {r['region']:<15s} {r['cidr']:<15s} "
            f"ESTAB={r['estab']:5d} <16k(est/all)={r['lt16k_pct']:4.1f}%/{r['all_lt16k_pct']:4.1f}% "
            f"0B={r.get('ba0_share',0.0):4.0f}% cliff={r['all_lt16k_of_stl']:4.1f}% fin<16k={r['fin_stl_lt16k']:4d}({r['fin_stl_lt16k_pct']:4.1f}%) "
            f"bs16={r['bs16_pct']:4.1f}% MSS128={r['mss128_pct']:4.1f}% >100k={r['gt100k_pct']:4.1f}% "
            f"u24={r['uniq_lt16k_p24']:3d}(t1={r['top1_p24_pct']:2.0f}%) KB/c={kb_s} "
            f"strk={r['crit_streak']}/{r['warn_streak']} [{flag}]"
        )

    flagged = [r for r in rows if r["status"] in ("CRIT_16K", "WARN_16K")]
    flagged.sort(key=lambda r: (0 if r["status"] == "CRIT_16K" else 1, -max(r["lt16k_pct"], r["all_lt16k_pct"])))
    if flagged:
        print(f"--- 🚨 16KB TRUNCATION ALERT / WATCH ({len(flagged)} EIPs) ---")
        for r in flagged:
            print(fmt_row(r))
    else:
        print("--- 🟢 16KB TRUNCATION ALERT / WATCH: NONE (0 EIPs) ---")

    non_tspu = [r for r in rows if r["status"] in ("WARN_CLIENT_CONC", "WARN_CONGESTION", "WARN_0B_NOISE")]
    if non_tspu:
        non_tspu.sort(key=lambda r: -max(r["lt16k_pct"], r["all_lt16k_pct"]))
        print(f"--- 🛡️ NON-TSPU FILTERED ANOMALY ({len(non_tspu)} EIPs; NOT counted as TSPU) ---")
        for r in non_tspu:
            print(fmt_row(r))

    if args.forensics:
        print("--- 🔬 TSPU vs NORMAL USER FORENSICS ---")
        for r in sorted(rows, key=lambda x: (x["region"], C.ip_sort_key(x["ip"]))):
            h0, h4k, h12k, h16k, h32k, h100k, hgt100k = r["hist"]
            stl_lt16_sum = h0 + h4k + h12k + h16k
            stl_gt16_sum = h32k + h100k + hgt100k
            print(fmt_row(r))
            print(
                f"    verdict={r['verdict']} | guards: dispersed={r['peer_dispersed']} "
                f"byte_cliff={r['has_byte_cliff']} tspu_fp={r['has_tspu_fp']}"
            )
            cliff_ratio = r["lt16k_rate"] / max(r["gt16k_rate"], 0.1)
            print(
                f"    stall_rate: <16KB={r['lt16k_rate']:4.1f}% ({r['lt16k']}/{r['est_lt16k']}) "
                f"vs >=16KB={r['gt16k_rate']:4.1f}% ({r['stl_gt16k']}/{r['est_gt16k']}) "
                f"[ratio={cliff_ratio:.2f}x] | "
                f"lt16k_of_stl={r['lt16k_of_stl']:4.1f}% (all={r['all_lt16k_of_stl']:4.1f}%, "
                f"fin={r['fin_lt16k_of_fin_stl']:4.1f}% [{r['fin_stl_lt16k']}/{r['fin_stl_lt16k']+r['fin_stl_gt16k']}])"
            )
            print(
                f"    bytes_acked_stall_hist: "
                f"0B={h0} 1-4K={h4k} 4-12K={h12k} 12-16K={h16k} [sum<16K={stl_lt16_sum}] | "
                f"16-32K={h32k} 32-100K={h100k} >100K={hgt100k} [sum>=16K={stl_gt16_sum}]"
            )
            print(
                f"    peer_spread(<16K): uniq_ips={r['uniq_lt16k_ips']} uniq_/24={r['uniq_lt16k_p24']} "
                f"top1_/24={r['top1_p24_cnt']}({r['top1_p24_pct']:.1f}%) "
                f"top1_ip={r['top1_ip_cnt']}({r['top1_ip_pct']:.1f}%)"
            )
    else:
        fra_rows = [r for r in rows if r["region"] == "ger-frankfurt-1"]
        if fra_rows:
            print("--- TOP 5 FRA <16KB STALL (baseline sanity) ---")
            for r in sorted(fra_rows, key=lambda x: max(x["lt16k_pct"], x["all_lt16k_pct"]), reverse=True)[:5]:
                print(fmt_row(r))

    if ssh_errs:
        print(f"--- SSH_ERR ({len(ssh_errs)}) ---")
        for ip, reg, err in sorted(ssh_errs):
            print(f"  {ip:<15s} ({reg}): {err}")

    if vms_ok < max(1, int(len(vms) * 0.8)):
        sys.exit(1)


if __name__ == "__main__":
    main()
