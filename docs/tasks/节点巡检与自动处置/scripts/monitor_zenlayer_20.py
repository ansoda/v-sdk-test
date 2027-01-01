#!/usr/bin/env python3
"""Unified patrol monitor for all managed Zenlayer Frankfurt 4C8G VMs (currently 30 VMs:
20x PROD B2 vless_grpc:2083 + 10x 5-Arm A/B protocol matrix).
Covers:
  1. BI live/health, connections, 1h & 15m RU connectivity (fleet + per-arm A/B breakdown) & <80% alerts
  2. CPU / Memory / load1 / 60s real-time NIC bandwidth (node_system_stats)
  3. 1h / 24h business traffic (traffic_rollup)
  4. Parallel Linux kernel `ss -tin` ~16KB truncation/stall scan on each node's actual listening port

Reads inventory from state/zenlayer/active_zenlayer_20.json (isolated from Kaopu state/allocated_*.json).
"""
import concurrent.futures
import json
import math
import os
import statistics
import subprocess
import sys
import time
from collections import defaultdict

import kaopu_common as C

INV_PATH = os.path.join(C.STATE_DIR, "zenlayer", "active_zenlayer_20.json")

REMOTE_16KB_PY = r"""
import re, subprocess, sys
port = sys.argv[1] if len(sys.argv) > 1 else "2083"
out = subprocess.check_output(["ss", "-tin", f"sport = :{port}"], text=True, stderr=subprocess.DEVNULL)
lines = out.splitlines()
re_ba = re.compile(r"bytes_acked:(\d+)")
re_bs = re.compile(r"bytes_sent:(\d+)")
re_rt = re.compile(r"retrans:(\d+)/(\d+)")
re_un = re.compile(r"unacked:(\d+)")
re_rto = re.compile(r"rto:(\d+)")
re_lr = re.compile(r"lastrcv:(\d+)")
re_mss = re.compile(r"mss:(\d+)")

est = stl = lt16 = bs16 = mss128 = gt100 = fin_tot = fin_lt16 = ba0 = 0
i = 0
n = len(lines)
while i < n:
    ln = lines[i]
    if not ln or ln[0].isspace() or ln.startswith("State"):
        i += 1; continue
    st = ln.split(None, 1)[0]
    info = lines[i + 1] if (i + 1 < n and lines[i + 1][:1].isspace()) else ""
    i += 2 if info else 1
    m_ba = re_ba.search(info); ba = int(m_ba.group(1)) if m_ba else 0
    m_bs = re_bs.search(info); bs = int(m_bs.group(1)) if m_bs else 0
    m_rt = re_rt.search(info); rt_cur = int(m_rt.group(1)) if m_rt else 0; rt_tot = int(m_rt.group(2)) if m_rt else 0
    m_un = re_un.search(info); un = int(m_un.group(1)) if m_un else 0
    m_rto = re_rto.search(info); rto = int(m_rto.group(1)) if m_rto else 0
    m_lr = re_lr.search(info); lr = int(m_lr.group(1)) if m_lr else 0
    m_mss = re_mss.search(info); mss = int(m_mss.group(1)) if m_mss else 1460
    stalled = (rt_cur > 0) or (rt_tot > 0 and un > 0) or (rto >= 1000 and un > 0) or (un > 0 and lr > 5000)
    if st == "ESTAB":
        est += 1
        if ba >= 102400: gt100 += 1
        if stalled:
            stl += 1
            if ba < 16384:
                lt16 += 1
                if ba == 0: ba0 += 1
            if 12288 <= bs <= 22528 and ba < 16384: bs16 += 1
            if mss <= 128: mss128 += 1
    elif st in ("FIN-WAIT-1", "LAST-ACK"):
        fin_tot += 1
        if stalled and ba < 16384:
            fin_lt16 += 1
print(f"{est}\t{stl}\t{lt16}\t{bs16}\t{mss128}\t{gt100}\t{fin_tot}\t{fin_lt16}\t{ba0}")
"""


def pct(vals, p):
    if not vals:
        return 0.0
    s = sorted(vals)
    return s[min(len(s) - 1, max(0, math.ceil(len(s) * p / 100.0) - 1))]


def fmt_bytes(b):
    tb = b / (1024 ** 4)
    return f"{tb:.2f} TB" if tb >= 1.0 else f"{b / (1024 ** 3):.1f} GB"


def rate(n, f):
    return (100.0 * (n - f) / n) if n > 0 else -1.0


def fmt_r(r):
    return f"{r:5.1f}%" if r >= 0 else "   -  "


def empty_bucket():
    return {"n": 0, "f": 0, "ms": 0.0, "ok": 0, "ios_n": 0, "ios_f": 0, "and_n": 0, "and_f": 0,
            "rt_n": 0, "rt_f": 0, "mf_n": 0, "mf_f": 0, "bl_n": 0, "bl_f": 0, "mts_n": 0, "mts_f": 0}


def add_row(b, prod, asn, sn, bf, sms, sok):
    b["n"] += sn; b["f"] += bf; b["ms"] += sms; b["ok"] += sok
    if prod in C.IOS_PRODS: b["ios_n"] += sn; b["ios_f"] += bf
    elif prod in C.AND_PRODS: b["and_n"] += sn; b["and_f"] += bf
    if asn == 12389: b["rt_n"] += sn; b["rt_f"] += bf
    elif asn == 31133: b["mf_n"] += sn; b["mf_f"] += bf
    elif asn == 16345: b["bl_n"] += sn; b["bl_f"] += bf
    elif asn == 8359: b["mts_n"] += sn; b["mts_f"] += bf


def agg_stats(rows, id_to_ip, nodes_meta):
    by_ip = defaultdict(empty_bucket)
    by_arm = defaultdict(empty_bucket)
    tot = empty_bucket()
    for r in rows:
        nid, prod, asn, sn, bf, sms, sok = int(r[0]), r[1], int(r[2]), int(r[3]), int(r[4]), float(r[5]), int(r[6])
        ip = id_to_ip.get(nid)
        if not ip:
            continue
        arm = nodes_meta[ip].get("arm") or "PROD-B2-gRPC-2083"
        add_row(by_ip[ip], prod, asn, sn, bf, sms, sok)
        add_row(by_arm[arm], prod, asn, sn, bf, sms, sok)
        add_row(tot, prod, asn, sn, bf, sms, sok)
    return by_ip, by_arm, tot


def probe_16kb_one(args):
    ip, port = args
    try:
        p = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
             "-o", "ConnectTimeout=6", f"root@{ip}", f"python3 - {port}"],
            input=REMOTE_16KB_PY, text=True, capture_output=True, timeout=15,
        )
        if p.returncode != 0 or not p.stdout.strip():
            return ip, None, (p.stderr or f"rc={p.returncode}").strip()[:60]
        vals = [int(x) for x in p.stdout.strip().splitlines()[-1].split("\t")]
        return ip, vals, ""
    except Exception as e:
        return ip, None, str(e)[:60]


def main():
    if not os.path.exists(INV_PATH):
        print(f"ERROR: missing {INV_PATH}", file=sys.stderr)
        sys.exit(1)
    inv = json.load(open(INV_PATH, encoding="utf-8"))
    nodes_meta = {n["ip"]: n for n in inv["nodes"]}
    ips = sorted(nodes_meta.keys(), key=C.ip_sort_key)
    n_total = len(ips)
    ips_sql = ",".join(f"'{ip}'" for ip in ips)
    pair_conds = " OR ".join(
        f"(server='{n['ip']}' AND delivery_mode='{n.get('mode','vless_grpc')}' AND port={int(n.get('port',2083))})"
        for n in inv["nodes"]
    )

    bi_body = f"""
now_ts = int(time.time())
nodes_r = q("SELECT id, server, port, delivery_mode, status, health, conns_num, COALESCE(physical_load,0), COALESCE(country_code,''), COALESCE(city_name,''), UNIX_TIMESTAMP()-last_beat_at, UNIX_TIMESTAMP()-created_at FROM nodes WHERE ({pair_conds}) AND status=10 ORDER BY last_beat_at ASC")
nodes = {{}}
id_to_ip = {{}}
for r in nodes_r:
    nid = int(r[0]); srv = r[1]
    if srv in nodes:
        id_to_ip.pop(nodes[srv]["id"], None)
    nodes[srv] = {{"id": nid, "port": int(r[2]), "mode": r[3], "status": int(r[4]), "health": int(r[5]), "conns": int(r[6] or 0), "load": float(r[7] or 0), "cc": r[8], "city": r[9], "age": int(r[10] or 0), "uptime_s": int(r[11] or 0)}}
    id_to_ip[nid] = srv

def q_asn(win):
    if not id_to_ip: return []
    ids = ",".join(str(x) for x in id_to_ip)
    return q(f'''
    SELECT node_id, product_code,
           CASE WHEN client_asn IN (8359, 25159, 28884, 29497) THEN 8359
                WHEN client_asn IN (3216, 8402, 16345) THEN 16345
                WHEN client_asn = 12389 THEN 12389
                WHEN client_asn = 31133 THEN 31133
                ELSE 0 END AS asn_grp,
           SUM(sample_count), SUM(b4), SUM(sum_ms), SUM(sample_count - b4)
    FROM node_client_asn_stats FORCE INDEX (PRIMARY)
    WHERE node_id IN ({{ids}}) AND country_code='RU' AND window_start >= {{now_ts - win}}
    GROUP BY node_id, product_code, asn_grp
    ''')

sys_r = q("SELECT server, cpu_percent, memory_percent, load1, active_conns, UNIX_TIMESTAMP()-updated_at, COALESCE(payload, '{{}}') FROM node_system_stats WHERE server IN ({ips_sql})")
t1h = q("SELECT COUNT(DISTINCT server), COALESCE(SUM(upload_bytes),0), COALESCE(SUM(download_bytes),0) FROM traffic_rollup FORCE INDEX (idx_prune) WHERE grain=1 AND bucket_ts >= UNIX_TIMESTAMP()-3600 AND traffic_scope='node' AND server IN ({ips_sql})")
t24h = q("SELECT COUNT(DISTINCT server), COALESCE(SUM(upload_bytes),0), COALESCE(SUM(download_bytes),0) FROM traffic_rollup FORCE INDEX (idx_prune) WHERE grain=2 AND bucket_ts >= FLOOR(UNIX_TIMESTAMP()/3600)*3600 - 23*3600 AND traffic_scope='node' AND server IN ({ips_sql})")
tr_ip = q("SELECT server, COALESCE(SUM(upload_bytes+download_bytes),0) FROM traffic_rollup FORCE INDEX (idx_prune) WHERE grain=1 AND bucket_ts >= UNIX_TIMESTAMP()-3600 AND traffic_scope='node' AND server IN ({ips_sql}) GROUP BY server")

print(json.dumps({{"now": now_ts, "nodes": nodes, "s60": q_asn(3600), "s15": q_asn(900), "sys": sys_r, "t1h": t1h, "t24h": t24h, "tr_ip": tr_ip}}))
"""
    data = json.loads(C.run_bastion_bi_script(bi_body, timeout=75, retries=3))
    nodes = data["nodes"]
    id_to_ip = {v["id"]: k for k, v in nodes.items()}
    by60, arm60, tot60 = agg_stats(data["s60"], id_to_ip, nodes_meta)
    by15, arm15, tot15 = agg_stats(data["s15"], id_to_ip, nodes_meta)

    live_cnt = len(nodes)
    h10_cnt = sum(1 for v in nodes.values() if v["health"] == 10)
    tot_conns = sum(v["conns"] for v in nodes.values())
    print(f"=== ZENLAYER {n_total}-VM MONITOR (FRA 4C8G: B2 + 4-Arm A/B) @ {C.cst_now()} ===")
    print(f"LIVE: {live_cnt}/{n_total} | HEALTHY(h=10): {h10_cnt}/{n_total} | TOTAL_CONNS: {tot_conns:,}")

    def fmt_win(label, t):
        xmts_n, xmts_f = t["n"] - t["mts_n"], t["f"] - t["mts_f"]
        and_sh = (100.0 * t["and_n"] / t["n"]) if t["n"] > 0 else 0.0
        ms = (t["ms"] / t["ok"]) if t["ok"] > 0 else 0.0
        return (f"  {label:<24s} All={fmt_r(rate(t['n'],t['f']))} xMTS={fmt_r(rate(xmts_n,xmts_f))} "
                f"iOS={fmt_r(rate(t['ios_n'],t['ios_f']))} And={fmt_r(rate(t['and_n'],t['and_f']))} AndSh={and_sh:4.1f}% "
                f"RT={fmt_r(rate(t['rt_n'],t['rt_f']))} MF={fmt_r(rate(t['mf_n'],t['mf_f']))} "
                f"BL={fmt_r(rate(t['bl_n'],t['bl_f']))} MTS={fmt_r(rate(t['mts_n'],t['mts_f']))} ms={ms:4.0f} N={t['n']}")

    print(fmt_win("ALL_RU_1H", tot60))
    print(fmt_win("ALL_RU_15M", tot15))

    # Per-Arm A/B protocol breakdown
    arms_ordered = []
    for n in inv["nodes"]:
        a = n.get("arm") or "PROD-B2-gRPC-2083"
        if a not in arms_ordered:
            arms_ordered.append(a)
    print("--- BY ARM / PROTOCOL (15m / 60m RU) ---")
    for arm in arms_ordered:
        arm_ips = [n["ip"] for n in inv["nodes"] if (n.get("arm") or "PROD-B2-gRPC-2083") == arm]
        a_conns = sum((nodes.get(ip) or {}).get("conns", 0) for ip in arm_ips)
        a_h10 = sum(1 for ip in arm_ips if (nodes.get(ip) or {}).get("health") == 10)
        t15 = arm15[arm]; t60 = arm60[arm]
        ms15 = (t15["ms"] / t15["ok"]) if t15["ok"] > 0 else 0.0
        print(f"  {arm:<24s} {a_h10:2d}/{len(arm_ips):<2d} c={a_conns:6d} | "
              f"15m={fmt_r(rate(t15['n'],t15['f']))}(N={t15['n']:5d} iOS={fmt_r(rate(t15['ios_n'],t15['ios_f']))} And={fmt_r(rate(t15['and_n'],t15['and_f']))} ms={ms15:3.0f}) | "
              f"60m={fmt_r(rate(t60['n'],t60['f']))}(N={t60['n']:6d})")

    # Flag any unhealthy, <80%, or silent-drain (survivor-bias) node
    alerts = []
    silent_drain = []
    arm_live_nodes = defaultdict(list)
    for ip in ips:
        nd = nodes.get(ip)
        if nd and nd["health"] == 10:
            arm = nodes_meta[ip].get("arm") or "PROD-B2-gRPC-2083"
            arm_live_nodes[arm].append((ip, nd["conns"], by60[ip]["n"], by15[ip]["n"]))

    arm_medians = {}
    for arm, items in arm_live_nodes.items():
        if len(items) >= 4:
            arm_medians[arm] = (
                statistics.median([x[1] for x in items]),
                statistics.median([x[2] for x in items]),
                statistics.median([x[3] for x in items]),
            )

    for ip in ips:
        meta = nodes_meta[ip]
        nm = meta["name"]
        arm = meta.get("arm") or "PROD-B2-gRPC-2083"
        nd = nodes.get(ip)
        if not nd or nd["health"] != 10:
            alerts.append(f"  🔴 {ip:<15s} {nm:<18s} [{arm}] DOWN/UNHEALTHY ({nd})")
            continue
        b60, b15 = by60[ip], by15[ip]
        r60, r15 = rate(b60["n"], b60["f"]), rate(b15["n"], b15["f"])
        if (b60["n"] >= 30 and r60 < 80.0) or (b15["n"] >= 30 and r15 < 80.0):
            alerts.append(f"  🟡 {ip:<15s} {nm:<18s} [{arm}] 1h={r60:5.1f}%(N={b60['n']}) 15m={r15:5.1f}%(N={b15['n']}) conns={nd['conns']}")
        if nd.get("uptime_s", 99999) < 10800:
            continue
        if arm in arm_medians:
            med_c, med_n60, med_n15 = arm_medians[arm]
            c_ratio = (nd["conns"] / med_c) if med_c > 0 else 1.0
            n60_ratio = (b60["n"] / med_n60) if med_n60 > 0 else 1.0
            if (b15["n"] == 0 and med_n15 >= 50) or (med_c >= 500 and med_n60 >= 300 and c_ratio < 0.20 and n60_ratio < 0.20):
                silent_drain.append(
                    f"  🟣 {ip:<15s} {nm:<18s} [{arm}] Conns={nd['conns']}({c_ratio*100:4.1f}% med {med_c:.0f}) 1hN={b60['n']}({n60_ratio*100:4.1f}% med {med_n60:.0f}) 15mN={b15['n']} 1h={fmt_r(r60)}"
                )
        elif b60["n"] == 0 or (nd["conns"] < 100 and b15["n"] == 0):
            silent_drain.append(
                f"  🟣 {ip:<15s} {nm:<18s} [{arm}] Conns={nd['conns']} 1hN={b60['n']} 15mN={b15['n']} (zero/near-zero traffic)"
            )

    if alerts:
        print("--- ⚠️ ZENLAYER ALERTS (health!=10 or <80%) ---")
        for a in alerts:
            print(a)
    else:
        print(f"--- 🟢 ZENLAYER ALERTS: NONE (all {n_total} healthy & >=80%) ---")
    if silent_drain:
        print(f"--- 🟣 ZENLAYER SILENT DRAIN / SURVIVOR-BIAS WATCH ({len(silent_drain)}) ---")
        for s in silent_drain:
            print(s)

    # CPU / MEM / BW
    sys_rows = []
    for r in data["sys"]:
        ip = r[0]
        try:
            pl = json.loads(r[6]) if r[6] and r[6] != "NULL" else {}
        except Exception:
            pl = {}
        # Zenlayer z2a uses Linux net_failover (eth0 master + eth2 SR-IOV VF slave),
        # so sirius ReportManager's sum over all non-lo /proc/net/dev interfaces double-counts bytes by 2.0x.
        tx_mbps = int(pl.get("sent_bytes") or 0) * 8.0 / 60.0 / 1_000_000.0 / 2.0
        rx_mbps = int(pl.get("recv_bytes") or 0) * 8.0 / 60.0 / 1_000_000.0 / 2.0
        sys_rows.append({
            "ip": ip, "name": nodes_meta[ip]["name"],
            "cpu": float(r[1]), "mem": float(r[2]), "load1": float(r[3]), "conns": int(r[4]),
            "steal": float(pl.get("cpu_steal_percent") or 0.0),
            "tx_mbps": tx_mbps, "rx_mbps": rx_mbps,
        })
    if sys_rows:
        cpus = [x["cpu"] for x in sys_rows]; mems = [x["mem"] for x in sys_rows]
        lds = [x["load1"] for x in sys_rows]; stls = [x["steal"] for x in sys_rows]
        txs = [x["tx_mbps"] for x in sys_rows]; rxs = [x["rx_mbps"] for x in sys_rows]
        print(f"  CPU/MEM (rep={len(sys_rows)}/{n_total}) | CPU avg={sum(cpus)/len(cpus):4.1f}% p90={pct(cpus,90):4.1f}% max={max(cpus):4.1f}% "
              f"(steal={sum(stls)/len(stls):3.1f}% >=70:{sum(c>=70 for c in cpus)} >=80:{sum(c>=80 for c in cpus)}) | "
              f"MEM avg={sum(mems)/len(mems):4.1f}% p90={pct(mems,90):4.1f}% max={max(mems):4.1f}% (>=75:{sum(m>=75 for m in mems)} >=85:{sum(m>=85 for m in mems)}) | load1={sum(lds)/len(lds):4.2f}")
        print(f"  NIC BW  (rep={len(sys_rows)}/{n_total}, net_failover /2) | TX sum={sum(txs)/1000:5.2f} Gbps avg={sum(txs)/len(txs):5.1f} Mbps p90={pct(txs,90):5.1f} max={max(txs):5.1f} | "
              f"RX sum={sum(rxs)/1000:5.2f} Gbps avg={sum(rxs)/len(rxs):5.1f} Mbps")
        top_c = sorted(sys_rows, key=lambda x: x["cpu"], reverse=True)[:3]
        print("  TOP3 CPU: " + " | ".join(f"{x['ip']} CPU={x['cpu']:.1f}% MEM={x['mem']:.1f}% TX={x['tx_mbps']:.0f}M c={x['conns']}" for x in top_c))

    if data["t1h"]:
        c1, u1, d1 = int(data["t1h"][0][0]), int(data["t1h"][0][1]), int(data["t1h"][0][2])
        tot1 = u1 + d1
        print(f"  TRAFFIC 1h ({c1} IPs): Total={fmt_bytes(tot1)} (DL={fmt_bytes(d1)}, UL={fmt_bytes(u1)}) | Equiv BW={tot1*8/3600/1e9:.2f} Gbps")
    if data["t24h"]:
        c24, u24, d24 = int(data["t24h"][0][0]), int(data["t24h"][0][1]), int(data["t24h"][0][2])
        tot24 = u24 + d24
        print(f"  TRAFFIC 24h ({c24} IPs): Total={fmt_bytes(tot24)} | Equiv BW={tot24*8/86400/1e9:.2f} Gbps")

    # 16KB truncation scan (parallel SSH on each node's actual port)
    tr_map = {r[0]: int(r[1]) for r in data["tr_ip"]}
    t16 = time.monotonic()
    probe_args = [(ip, int(nodes_meta[ip].get("port", 2083))) for ip in ips]
    with concurrent.futures.ThreadPoolExecutor(max_workers=35) as ex:
        res16 = list(ex.map(probe_16kb_one, probe_args))
    ok16 = [(ip, v) for ip, v, err in res16 if v is not None]
    err16 = [(ip, err) for ip, v, err in res16 if v is None]
    est_rates, all_rates, gt100_rates = [], [], []
    crit16, warn16, noise0b = [], [], []
    for ip, v in ok16:
        est, stl, lt16, bs16, mss128, gt100, fin_tot, fin_lt16 = v[:8]
        ba0 = v[8] if len(v) > 8 else 0
        denom_all = max(est + fin_tot, 1)
        r_est = 100.0 * lt16 / max(est, 1)
        r_all = 100.0 * (lt16 + fin_lt16) / denom_all
        r_gt100 = 100.0 * gt100 / max(est, 1)
        ba0_share = 100.0 * ba0 / max(lt16, 1)
        bs16_pct = 100.0 * bs16 / max(est, 1)
        fin_lt16_pct = 100.0 * fin_lt16 / denom_all
        nz_lt16_pct = 100.0 * (max(lt16 - ba0, 0) + fin_lt16) / denom_all
        is_0b_noise = (ba0_share >= 70.0 and bs16_pct < 1.5 and fin_lt16_pct < 10.0 and nz_lt16_pct < 8.0)
        est_rates.append(r_est); all_rates.append(r_all); gt100_rates.append(r_gt100)
        if est >= 30 and r_est >= 12.0 and ((r_all >= 25.0 and r_gt100 < 12.0) or (r_est >= 20.0 and mss128 / max(est, 1) >= 0.15)):
            if is_0b_noise:
                noise0b.append((ip, nodes_meta[ip].get("arm", "-"), est, r_est, ba0_share))
            else:
                crit16.append((ip, nodes_meta[ip].get("arm", "-"), est, r_est, r_all, r_gt100))
        elif est >= 30 and r_est >= 8.0 and r_all >= 15.0 and r_gt100 < 15.0:
            if is_0b_noise:
                noise0b.append((ip, nodes_meta[ip].get("arm", "-"), est, r_est, ba0_share))
            else:
                warn16.append((ip, nodes_meta[ip].get("arm", "-"), est, r_est, r_all, r_gt100))
    med_e = pct(est_rates, 50); med_a = pct(all_rates, 50); p90_a = pct(all_rates, 90); max_a = max(all_rates, default=0.0)
    med_g = pct(gt100_rates, 50)
    print(f"  16KB SCAN (probed={len(ok16)}/{n_total}, {time.monotonic()-t16:.1f}s) | <16k(est/all) med={med_e:.2f}%/{med_a:.2f}% p90={p90_a:.2f}% max={max_a:.2f}% | "
          f">100k med={med_g:.1f}% | CRIT={len(crit16)} WARN={len(warn16)} 0B_NOISE={len(noise0b)}" + (f" SSH_ERR={len(err16)}" if err16 else ""))
    for ip, arm, est, re_, ra, rg in crit16 + warn16:
        print(f"    ⚠️ 16KB {ip} [{arm}]: ESTAB={est} <16k(est/all)={re_:.1f}%/{ra:.1f}% >100k={rg:.1f}%")


if __name__ == "__main__":
    main()
