#!/usr/bin/env python3
"""Side-by-side 4C8G 109/79 B2 cohort + Dual-EIP pilot (P1/P2) 15m/60m RU report.
Reads active IPs from state/allocated_109_64_216.json & state/allocated_79_183_217.json.
"""
import json
import os
from collections import defaultdict

import kaopu_common as C

# Dual-EIP pilot nodes (fixed 2 VMs, 4 EIPs)
DUAL_PILOT_META = {
    "79.183.217.238": ("D1", "P1-M-B2"),
    "79.183.217.239": ("D1", "P1-S-B2"),
    "109.64.216.215": ("D2", "P2-M-B2"),
    "109.64.216.219": ("D2", "P2-S-B2"),
}


def load_ips_from_files(files):
    ips = set()
    for fn in files:
        p = os.path.join(C.STATE_DIR, fn)
        if not os.path.exists(p):
            continue
        with open(p, "r", encoding="utf-8") as f:
            d = json.load(f)
        for a in d.get("active_allocations", []):
            ips.add(a["ip"])
    return sorted(ips, key=C.ip_sort_key)


def load_4c8g_ips():
    return load_ips_from_files(("allocated_109_64_216.json", "allocated_79_183_217.json"))


def load_mrs_ips():
    return load_ips_from_files(C.MRS_ACTIVE_SUBNET_FILES)


def query_bi(ips):
    ips_sql = ",".join(f"'{ip}'" for ip in ips)
    body = f"""
lat_expr = "SUM(sum_ms)"
now_ts = int(time.time())
rows = q('''
SELECT id, server, port, conns_num, created_at,
       COALESCE(delivery_mode,''),
       COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config, '$.tls.server_name')), ''),
       COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config, '$.tls.utls.fingerprint')), ''),
       COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config, '$.custom_info_required')), ''),
       COALESCE(physical_load, 0)
FROM nodes
WHERE status = 10 AND server IN ({ips_sql}) AND last_beat_at >= UNIX_TIMESTAMP() - 3600
ORDER BY last_beat_at ASC
''')
nodes = {{}}
id_to_ip = {{}}
for r in rows:
    nid = int(r[0]); srv = r[1]
    if srv in nodes:
        id_to_ip.pop(nodes[srv]["id"], None)
    nodes[srv] = {{
        "id": nid, "port": int(r[2]), "conns": int(r[3] or 0),
        "created": int(r[4] or 0), "dmode": r[5], "sni": r[6] or "-",
        "fp": r[7] or "-", "ci": r[8] or "-", "load": float(r[9] or 0),
    }}
    id_to_ip[nid] = srv

def q_stats(win_sec):
    if not id_to_ip:
        return []
    ids = ",".join(str(x) for x in id_to_ip)
    win = now_ts - win_sec
    return q(f'''
    SELECT node_id, product_code,
           CASE WHEN client_asn IN (8359, 28884) THEN 8359
                WHEN client_asn = 16345 THEN 16345
                WHEN client_asn = 12389 THEN 12389
                WHEN client_asn = 31133 THEN 31133
                ELSE 0 END AS asn_grp,
           SUM(sample_count), SUM(b4), {{lat_expr}}, SUM(sample_count - b4)
    FROM node_client_asn_stats FORCE INDEX (PRIMARY)
    WHERE node_id IN ({{ids}}) AND country_code = 'RU' AND window_start >= {{win}}
    GROUP BY node_id, product_code, asn_grp
    ''')

print(json.dumps({{
    "now": now_ts,
    "nodes": nodes,
    "s15": q_stats(900),
    "s60": q_stats(3600),
}}))
"""
    out = C.run_bastion_bi_script(body, timeout=75)
    return json.loads(out)


def eb():
    return {
        "all_ok": 0, "all_n": 0, "ios_ok": 0, "ios_n": 0, "and_ok": 0, "and_n": 0,
        "rt_ok": 0, "rt_n": 0, "mf_ok": 0, "mf_n": 0, "bl_ok": 0, "bl_n": 0,
        "mts_ok": 0, "mts_n": 0, "lat_sum": 0.0, "lat_n": 0,
    }


def merge_b(dst, src):
    for k in dst:
        dst[k] += src[k]


def agg_stats(rows, id_to_ip):
    by_ip = defaultdict(eb)
    for nid, pc, ag, n, f, lsum, ok_n in rows:
        ip = id_to_ip.get(int(nid))
        if not ip:
            continue
        n = int(n); f = int(f); ok = n - f; ag = int(ag)
        b = by_ip[ip]
        b["all_n"] += n; b["all_ok"] += ok
        b["lat_sum"] += float(lsum or 0); b["lat_n"] += int(ok_n or 0)
        if pc in C.IOS_PRODS:
            b["ios_n"] += n; b["ios_ok"] += ok
        elif pc in C.AND_PRODS:
            b["and_n"] += n; b["and_ok"] += ok
        if ag == 12389:
            b["rt_n"] += n; b["rt_ok"] += ok
        elif ag == 31133:
            b["mf_n"] += n; b["mf_ok"] += ok
        elif ag == 16345:
            b["bl_n"] += n; b["bl_ok"] += ok
        elif ag == 8359:
            b["mts_n"] += n; b["mts_ok"] += ok
    return by_ip


def fpct(ok, n):
    return f"{ok/n*100:5.1f}" if n > 0 else "    -"


def fms(b):
    return f"{b['lat_sum']/b['lat_n']:4.0f}" if b["lat_n"] > 0 else "   -"


def main():
    fra_ips = load_4c8g_ips()
    mrs_ips = load_mrs_ips()
    all_ips = sorted(set(fra_ips) | set(mrs_ips), key=C.ip_sort_key)
    data = query_bi(all_ips)
    now_ts = data["now"]
    nodes = data["nodes"]
    id_to_ip = {v["id"]: ip for ip, v in nodes.items()}
    s15 = agg_stats(data["s15"], id_to_ip)
    s60 = agg_stats(data["s60"], id_to_ip)

    print(f"=== 4C8G (109/79 + MRS) B2 & DUAL-EIP REPORT @ {C.cst_now()} ===")
    hdr = f"{'Tag':9} {'IP:Port':20} {'Mode':19} {'SNI':18} {'Age':>5} {'Conn':>5} {'Ld':>4} | {'15mN':>5} {'All':>5} {'iOS':>5} {'And':>5} {'RT':>5} {'MF':>5} {'BL':>5} {'MTS':>5} {'ms':>4} | {'60mAll(N)':>12}"
    print(hdr)
    print("-" * len(hdr))

    cohort_15 = defaultdict(eb)
    cohort_60 = defaultdict(eb)
    cohort_conns = defaultdict(int)
    cohort_cnt = defaultdict(int)

    # Order: D1, D2 first, then FRA 109/79 IPs, then Marseille 4C8G B2 IPs
    ordered = []
    for ip, (grp, tag) in DUAL_PILOT_META.items():
        if ip in fra_ips:
            ordered.append((grp, tag, ip))
    for ip in fra_ips:
        if ip in DUAL_PILOT_META:
            continue
        nd = nodes.get(ip)
        if nd and nd["dmode"] == "vless_grpc":
            grp = "B2"
            tag = f"B2-{ip.split('.')[0]}.{ip.split('.')[-1]}"
        else:
            grp = "OTHER"
            tag = f"OT-{ip.split('.')[0]}.{ip.split('.')[-1]}"
        ordered.append((grp, tag, ip))
    for ip in mrs_ips:
        tag = f"FR-{ip.split('.')[2]}.{ip.split('.')[3]}"
        ordered.append(("MRS", tag, ip))

    for grp, tag, ip in ordered:
        nd = nodes.get(ip)
        if not nd:
            print(f"{tag:9} {ip:20} OFFLINE")
            continue
        age_m = (now_ts - nd["created"]) / 60.0
        b15 = s15[ip]; b60 = s60[ip]
        merge_b(cohort_15[grp], b15)
        merge_b(cohort_60[grp], b60)
        cohort_conns[grp] += nd["conns"]
        cohort_cnt[grp] += 1
        sni_short = nd["sni"][:18]
        mode_short = nd["dmode"][:19]
        p60 = f"{b60['all_ok']/b60['all_n']*100:5.1f}%({b60['all_n']:4d})" if b60["all_n"] > 0 else "     -      "
        print(
            f"{tag:9} {ip+':'+str(nd['port']):20} {mode_short:19} {sni_short:18} {age_m:4.0f}m {nd['conns']:5d} {nd['load']:4.2f} | "
            f"{b15['all_n']:5d} {fpct(b15['all_ok'],b15['all_n'])} {fpct(b15['ios_ok'],b15['ios_n'])} {fpct(b15['and_ok'],b15['and_n'])} "
            f"{fpct(b15['rt_ok'],b15['rt_n'])} {fpct(b15['mf_ok'],b15['mf_n'])} {fpct(b15['bl_ok'],b15['bl_n'])} {fpct(b15['mts_ok'],b15['mts_n'])} {fms(b15)} | {p60}"
        )

    print("\n=== COHORT SUMMARY (last 15m RU + 60m RU) ===")
    shdr = f"{'Cohort':24} {'Nodes':>5} {'Conns':>6} | {'15mN':>6} {'All':>5} {'iOS':>5} {'And':>5} {'RT':>5} {'MF':>5} {'BL':>5} {'MTS':>5} {'ms':>4} | {'60mAll':>6} {'60mMF':>6} {'60mMTS':>6}"
    print(shdr)
    print("-" * len(shdr))
    names = {
        "D1": "Dual-EIP P1 (2xB2)",
        "D2": "Dual-EIP P2 (2xB2)",
        "B2": "B2 gRPC:2083 (109/79)",
        "MRS": "Marseille B2 (fr-mrs-1)",
        "OTHER": "Other 109/79",
    }
    for grp in ("D1", "D2", "B2", "MRS", "OTHER"):
        if cohort_cnt[grp] == 0:
            continue
        b15 = cohort_15[grp]; b60 = cohort_60[grp]
        print(
            f"{names[grp]:24} {cohort_cnt[grp]:5d} {cohort_conns[grp]:6d} | "
            f"{b15['all_n']:6d} {fpct(b15['all_ok'],b15['all_n'])} {fpct(b15['ios_ok'],b15['ios_n'])} {fpct(b15['and_ok'],b15['and_n'])} "
            f"{fpct(b15['rt_ok'],b15['rt_n'])} {fpct(b15['mf_ok'],b15['mf_n'])} {fpct(b15['bl_ok'],b15['bl_n'])} {fpct(b15['mts_ok'],b15['mts_n'])} {fms(b15)} | "
            f"{fpct(b60['all_ok'],b60['all_n'])}% {fpct(b60['mf_ok'],b60['mf_n'])}% {fpct(b60['mts_ok'],b60['mts_n'])}%"
        )


if __name__ == "__main__":
    main()
