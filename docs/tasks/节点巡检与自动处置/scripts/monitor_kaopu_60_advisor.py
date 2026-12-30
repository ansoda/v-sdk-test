#!/usr/bin/env python3
"""Read-only continuous monitor & upgrade/rotation advisor for all 60 Kaopu Cloud servers (62 EIPs).
Reads active IPs from state/allocated_*.json, queries TiDB BI (FORCE INDEX PRIMARY, last 1h RU + IR
split by iOS/Android/MTS/top ASNs), classifies each node, and persists round state/history in state/.
"""
import json
import os
import statistics
from collections import defaultdict

import kaopu_common as C

HIST_PATH = os.path.join(C.STATE_DIR, "monitor_kaopu_60_advisor_history.jsonl")
STATE_PATH = os.path.join(C.STATE_DIR, "monitor_kaopu_60_advisor_state.json")


def load_kaopu_60():
    meta = {}
    for cidr, a in C.load_active_allocations(active_only=False):
        meta[a["ip"]] = {
            "cidr": cidr,
            "region": a.get("region_code") or C.REGION,
            "instance_name": a.get("instance_name", ""),
            "instance_id": a.get("instance_id", ""),
            "style": a.get("style", ""),
            "role": a.get("role", "MAIN"),
            "allocated_at": a.get("allocated_at", ""),
        }
    return meta


def query_bi_60(ips):
    ips_sql = ",".join(f"'{ip}'" for ip in ips)
    body = f"""
now_ts = int(time.time())
rows = q('''
SELECT id, server, port, conns_num, name, country_code, city_name, last_beat_at, created_at,
       COALESCE(delivery_mode,''),
       COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config, '$.tls.server_name')), ''),
       COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config, '$.tls.utls.fingerprint')), ''),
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
        "bname": r[4], "cc": r[5], "city": r[6],
        "beat": int(r[7] or 0), "created": int(r[8] or 0),
        "dmode": r[9], "sni": r[10], "fp": r[11], "load": float(r[12] or 0),
    }}
    id_to_ip[nid] = srv

stats = []
if id_to_ip:
    ids = ",".join(str(x) for x in id_to_ip)
    win = now_ts - 3600
    stats = q(f'''
    SELECT node_id, country_code, product_code,
           CASE WHEN client_asn IN (8359, 28884) THEN 8359
                WHEN client_asn = 16345 THEN 16345
                WHEN client_asn = 12389 THEN 12389
                WHEN client_asn = 31133 THEN 31133
                ELSE 0 END AS asn_grp,
           SUM(sample_count), SUM(b4)
    FROM node_client_asn_stats FORCE INDEX (PRIMARY)
    WHERE node_id IN ({{ids}}) AND country_code IN ('RU','IR') AND window_start >= {{win}}
    GROUP BY node_id, country_code, product_code, asn_grp
    ''')
print(json.dumps({{"now": now_ts, "nodes": nodes, "stats": stats}}))
"""
    out = C.run_bastion_bi_script(body, timeout=75)
    return json.loads(out)


def eb():
    return {
        "all_ok": 0, "all_n": 0, "xm_ok": 0, "xm_n": 0,
        "ios_ok": 0, "ios_n": 0, "and_ok": 0, "and_n": 0,
        "ios_xm_ok": 0, "ios_xm_n": 0, "and_xm_ok": 0, "and_xm_n": 0,
        "mts_ok": 0, "mts_n": 0, "bl_ok": 0, "bl_n": 0,
        "rt_ok": 0, "rt_n": 0, "mf_ok": 0, "mf_n": 0,
        "ir_ok": 0, "ir_n": 0,
    }


def pct(ok, n):
    return f"{ok/n*100:5.1f}%" if n > 0 else "   -  "


def rate(ok, n):
    return (ok / n * 100.0) if n > 0 else None


def main():
    meta = load_kaopu_60()
    ips = sorted(meta.keys())
    data = query_bi_60(ips)
    now_ts = data["now"]
    nodes = data["nodes"]
    id_to_ip = {v["id"]: ip for ip, v in nodes.items()}

    state = json.load(open(STATE_PATH, encoding="utf-8")) if os.path.exists(STATE_PATH) else {"round": 0, "strikes": {}}
    state["round"] += 1
    strikes = state["strikes"]

    by_ip = defaultdict(eb)
    for nid, cc, pc, ag, n, f in data["stats"]:
        ip = id_to_ip.get(int(nid))
        if not ip:
            continue
        n = int(n); ok = n - int(f); ag = int(ag)
        b = by_ip[ip]
        if cc == "IR":
            b["ir_n"] += n; b["ir_ok"] += ok
            continue
        b["all_n"] += n; b["all_ok"] += ok
        is_ios = pc in C.IOS_PRODS
        is_and = pc in C.AND_PRODS
        if is_ios:
            b["ios_n"] += n; b["ios_ok"] += ok
        elif is_and:
            b["and_n"] += n; b["and_ok"] += ok
        if ag == 8359:
            b["mts_n"] += n; b["mts_ok"] += ok
        else:
            b["xm_n"] += n; b["xm_ok"] += ok
            if is_ios:
                b["ios_xm_n"] += n; b["ios_xm_ok"] += ok
            elif is_and:
                b["and_xm_n"] += n; b["and_xm_ok"] += ok
        if ag == 16345:
            b["bl_n"] += n; b["bl_ok"] += ok
        if ag == 12389:
            b["rt_n"] += n; b["rt_ok"] += ok
        if ag == 31133:
            b["mf_n"] += n; b["mf_ok"] += ok

    offline = []
    blackholes = []
    weak_rotate = []
    proto_upgrade = []
    cold_start = []
    healthy = []

    reg_grp = defaultdict(eb); reg_cnt = defaultdict(int)
    sub_grp = defaultdict(eb); sub_cnt = defaultdict(int)
    proto_grp = defaultdict(eb); proto_cnt = defaultdict(int)
    sni_grp = defaultdict(eb); sni_cnt = defaultdict(int)
    total_conns = 0

    for ip in ips:
        m = meta[ip]
        nd = nodes.get(ip)
        if not nd or (now_ts - nd["beat"]) > 300:
            age = (now_ts - nd["beat"]) if nd else -1
            offline.append((ip, m["instance_name"], age))
            strikes[ip] = strikes.get(ip, 0) + 1
            continue

        total_conns += nd["conns"]
        b = by_ip[ip]
        age_h = (now_ts - nd["created"]) / 3600.0
        is_vis = (nd["dmode"] == "vless_reality_vision")
        if is_vis:
            proto_key = f"Vision:{nd['port']}"
        elif nd["dmode"] == "vless_grpc":
            proto_key = f"gRPC:{nd['port']}"
        elif nd["dmode"] == "vless_grpc_reality":
            proto_key = f"gRPC+Reality:{nd['port']}"
        elif nd["dmode"] == "vless_grpc_tls":
            proto_key = f"gRPC+TLS:{nd['port']}"
        elif nd["dmode"] == "shadowsocks":
            proto_key = f"SS2022:{nd['port']}"
        elif nd["dmode"] == "hysteria2":
            proto_key = f"Hy2:{nd['port']}"
        elif nd["dmode"] == "vless_httpupgrade_tls":
            proto_key = f"HTTPUp+TLS:{nd['port']}"
        else:
            proto_key = f"WS:{nd['port']}"

        reg_cnt[m["region"]] += 1
        sub_cnt[m["cidr"]] += 1
        proto_cnt[proto_key] += 1
        if is_vis:
            sni_cnt[nd["sni"]] += 1
            for k in b:
                sni_grp[nd["sni"]][k] += b[k]
        for k in b:
            reg_grp[m["region"]][k] += b[k]
            sub_grp[m["cidr"]][k] += b[k]
            proto_grp[proto_key][k] += b[k]

        r_all = rate(b["all_ok"], b["all_n"])
        r_xm = rate(b["xm_ok"], b["xm_n"])
        r_ios = rate(b["ios_ok"], b["ios_n"])
        r_and = rate(b["and_ok"], b["and_n"])
        os_tot = b["ios_n"] + b["and_n"]
        and_sh = (b["and_n"] / os_tot * 100.0) if os_tot > 0 else 0.0

        rec = {
            "ip": ip, "inst": m["instance_name"], "cidr": m["cidr"],
            "region": m["region"], "role": m.get("role", "MAIN"),
            "proto": proto_key, "sni": nd["sni"], "conns": nd["conns"],
            "load": nd["load"], "age_h": round(age_h, 2),
            "all": r_all, "xm": r_xm, "ios": r_ios, "and": r_and,
            "and_sh": and_sh, "n": b["all_n"], "ios_n": b["ios_n"], "and_n": b["and_n"],
            "ir": rate(b["ir_ok"], b["ir_n"]), "ir_n": b["ir_n"],
            "mf": rate(b["mf_ok"], b["mf_n"]), "bl": rate(b["bl_ok"], b["bl_n"]), "mts": rate(b["mts_ok"], b["mts_n"]),
        }

        is_bh = (
            (b["xm_n"] >= 50 and r_xm is not None and r_xm < 45.0)
            or (b["ios_n"] >= 50 and r_ios is not None and r_ios < 55.0)
            or (b["all_n"] >= 25 and r_all is not None and r_all < 20.0)
        )
        if is_bh:
            strikes[ip] = strikes.get(ip, 0) + 1
            rec["strikes"] = strikes[ip]
            blackholes.append(rec)
        elif not is_vis:
            strikes.pop(ip, None)
            if b["and_n"] >= 50 and r_and is not None and r_and < 60.0:
                proto_upgrade.append(rec)
            else:
                healthy.append(rec)
        elif age_h < 3.0:
            strikes.pop(ip, None)
            cold_start.append(rec)
        elif (b["ios_n"] >= 100 and r_ios is not None and r_ios < 85.0) or (b["xm_n"] >= 300 and r_xm is not None and r_xm < 75.0 and and_sh < 70.0):
            strikes[ip] = strikes.get(ip, 0) + 1
            rec["strikes"] = strikes[ip]
            weak_rotate.append(rec)
        elif nd["port"] == 8443 and b["all_n"] >= 300 and r_all is not None and r_all < 78.0 and and_sh < 70.0:
            strikes[ip] = strikes.get(ip, 0) + 1
            rec["strikes"] = strikes[ip]
            proto_upgrade.append(rec)
        else:
            strikes.pop(ip, None)
            healthy.append(rec)

    for k in list(strikes.keys()):
        if k not in meta:
            strikes.pop(k, None)

    C.atomic_write_json(STATE_PATH, state)

    snap = {
        "ts": C.cst_now(), "round": state["round"], "live": len(ips) - len(offline),
        "conns": total_conns,
        "offline": len(offline), "blackholes": [x["ip"] for x in blackholes],
        "weak": [x["ip"] for x in weak_rotate],
        "cold": len(cold_start), "healthy": len(healthy),
    }
    os.makedirs(C.STATE_DIR, mode=0o700, exist_ok=True)
    with open(HIST_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(snap, ensure_ascii=False) + "\n")

    # Silent-drain / survivor-bias guard: flag mature MAIN nodes whose connections AND 1h samples
    # both drop below 20% of their peer cohort median (or 1h N == 0), catching scheduler drain / silent block.
    SECONDARY_IPS = {"79.183.217.239", "109.64.216.219"}
    all_live_recs = blackholes + weak_rotate + proto_upgrade + cold_start + healthy
    cohort_recs = defaultdict(list)
    for rec in all_live_recs:
        if rec["age_h"] < 3.0 or rec["role"] == "SECONDARY" or rec["ip"] in SECONDARY_IPS:
            continue
        if rec["region"] == "fr-marseille-1":
            ckey = f"fr-marseille-1:{rec['proto']}"
        elif rec["cidr"] in ("109.64.216.0/24", "79.183.217.0/24"):
            ckey = f"ger-frankfurt-1:109/79:{rec['proto']}"
        else:
            ckey = f"ger-frankfurt-1:45/130/135:{rec['proto']}"
        cohort_recs[ckey].append(rec)

    silent_drain = []
    for ckey, crecs in cohort_recs.items():
        if len(crecs) < 4:
            for r in crecs:
                if r["n"] == 0:
                    silent_drain.append((ckey, 0.0, 0.0, 0.0, 0.0, r))
            continue
        med_c = statistics.median([r["conns"] for r in crecs])
        med_n = statistics.median([r["n"] for r in crecs])
        for r in crecs:
            c_ratio = (r["conns"] / med_c) if med_c > 0 else 1.0
            n_ratio = (r["n"] / med_n) if med_n > 0 else 1.0
            zero_n = (r["n"] == 0 and med_n >= 200)
            both_low = (med_c >= 500 and med_n >= 300 and c_ratio < 0.20 and n_ratio < 0.20)
            if zero_n or both_low:
                silent_drain.append((ckey, med_c, med_n, c_ratio, n_ratio, r))

    print(f"=== KAOPU FLEET MONITOR ROUND #{state['round']} @ {C.cst_now()} ===")
    print(f"LIVE: {len(ips)-len(offline)}/{len(ips)} | TOTAL_CONNS: {total_conns:,} | BH: {len(blackholes)} | WEAK: {len(weak_rotate)} | PROTO_UPG: {len(proto_upgrade)} | COLD(<3h): {len(cold_start)} | SILENT_DRAIN: {len(silent_drain)} | HEALTHY: {len(healthy)}")

    print("\n--- 0. BY REGION (last 1h RU) ---")
    for k in sorted(reg_grp):
        b = reg_grp[k]; t = b["ios_n"] + b["and_n"]
        ash = f"{b['and_n']/t*100:5.1f}%" if t else "  -  "
        print(f"  {k:<16} cnt={reg_cnt[k]:>2} All={pct(b['all_ok'],b['all_n'])} xMTS={pct(b['xm_ok'],b['xm_n'])} iOS={pct(b['ios_ok'],b['ios_n'])} And={pct(b['and_ok'],b['and_n'])} AndSh={ash} RT={pct(b['rt_ok'],b['rt_n'])} MF={pct(b['mf_ok'],b['mf_n'])} BL={pct(b['bl_ok'],b['bl_n'])} MTS={pct(b['mts_ok'],b['mts_n'])} N={b['all_n']}")

    print("\n--- 1. BY SUBNET (last 1h RU) ---")
    for k in sorted(sub_grp):
        b = sub_grp[k]; t = b["ios_n"] + b["and_n"]
        ash = f"{b['and_n']/t*100:5.1f}%" if t else "  -  "
        print(f"  {k:<16} cnt={sub_cnt[k]:>2} All={pct(b['all_ok'],b['all_n'])} xMTS={pct(b['xm_ok'],b['xm_n'])} iOS={pct(b['ios_ok'],b['ios_n'])} And={pct(b['and_ok'],b['and_n'])} AndSh={ash} RT={pct(b['rt_ok'],b['rt_n'])} MF={pct(b['mf_ok'],b['mf_n'])} BL={pct(b['bl_ok'],b['bl_n'])} MTS={pct(b['mts_ok'],b['mts_n'])} N={b['all_n']}")

    print("\n--- 2. BY PROTOCOL/PORT (last 1h RU) ---")
    for k in sorted(proto_grp):
        b = proto_grp[k]; t = b["ios_n"] + b["and_n"]
        ash = f"{b['and_n']/t*100:5.1f}%" if t else "  -  "
        print(f"  {k:<16} cnt={proto_cnt[k]:>2} All={pct(b['all_ok'],b['all_n'])} xMTS={pct(b['xm_ok'],b['xm_n'])} iOS={pct(b['ios_ok'],b['ios_n'])} And={pct(b['and_ok'],b['and_n'])} AndSh={ash} N={b['all_n']}")

    print("\n--- 3. BY VISION SNI (last 1h RU) ---")
    for k in sorted(sni_grp):
        b = sni_grp[k]; t = b["ios_n"] + b["and_n"]
        ash = f"{b['and_n']/t*100:5.1f}%" if t else "  -  "
        print(f"  {k:<20} cnt={sni_cnt[k]:>2} All={pct(b['all_ok'],b['all_n'])} xMTS={pct(b['xm_ok'],b['xm_n'])} iOS={pct(b['ios_ok'],b['ios_n'])} And={pct(b['and_ok'],b['and_n'])} AndSh={ash} N={b['all_n']}")

    def fmt_r(v):
        return f"{v:5.1f}%" if v is not None else "   -  "

    if offline:
        print("\n--- 🔴 OFFLINE / STALE HEARTBEAT ---")
        for ip, inst, age in offline:
            print(f"  {ip:<15} {inst:<18} beat_age={age}s strikes={strikes.get(ip,0)}")

    if blackholes:
        print("\n--- 🔴 CONFIRMED / SUSPECTED BLACKHOLES (ROTATE IP IMMEDIATELY) ---")
        for x in sorted(blackholes, key=lambda r: r["xm"] or 0):
            print(f"  {x['ip']:<15} {x['proto']:<11} {x['inst']:<18} All={fmt_r(x['all'])} xMTS={fmt_r(x['xm'])} iOS={fmt_r(x['ios'])}({x['ios_n']}) And={fmt_r(x['and'])}({x['and_n']}) IR={fmt_r(x['ir'])}({x['ir_n']}) Conns={x['conns']} strikes={x['strikes']}")

    if weak_rotate:
        print("\n--- 🟠 MATURE WEAK NODES (CANDIDATES FOR IP ROTATION) ---")
        for x in sorted(weak_rotate, key=lambda r: r["ios"] or 999):
            print(f"  {x['ip']:<15} {x['proto']:<11} {x['inst']:<18} age={x['age_h']:5.1f}h All={fmt_r(x['all'])} xMTS={fmt_r(x['xm'])} iOS={fmt_r(x['ios'])}({x['ios_n']}) And={fmt_r(x['and'])}({x['and_n']}) AndSh={x['and_sh']:4.1f}% Conns={x['conns']} Load={x['load']:.2f} strikes={x['strikes']}")

    if proto_upgrade:
        print("\n--- 🟡 PROTOCOL / PORT UPGRADE CANDIDATES ---")
        for x in proto_upgrade:
            print(f"  {x['ip']:<15} {x['proto']:<11} {x['inst']:<18} age={x['age_h']:5.1f}h All={fmt_r(x['all'])} xMTS={fmt_r(x['xm'])} iOS={fmt_r(x['ios'])}({x['ios_n']}) And={fmt_r(x['and'])}({x['and_n']}) AndSh={x['and_sh']:4.1f}% Conns={x['conns']}")

    if cold_start:
        print(f"\n--- 🔵 COLD-START NEW NODES (<3h, DO NOT FALSE-ROTATE: {len(cold_start)} nodes) ---")
        for x in sorted(cold_start, key=lambda r: r["age_h"]):
            print(f"  {x['ip']:<15} {x['proto']:<11} {x['inst']:<18} age={x['age_h']:4.2f}h Conns={x['conns']:>4} All={fmt_r(x['all'])} iOS={fmt_r(x['ios'])}({x['ios_n']:>3}) And={fmt_r(x['and'])}({x['and_n']:>4}) AndSh={x['and_sh']:4.1f}% N={x['n']}")

    if silent_drain:
        print(f"\n--- 🟣 SILENT DRAIN / SURVIVOR-BIAS WATCH (<20% peer median conns & 1h N, or N=0: {len(silent_drain)} nodes) ---")
        for ckey, med_c, med_n, c_ratio, n_ratio, x in sorted(silent_drain, key=lambda t: t[4]):
            print(f"  {x['ip']:<15} {x['inst']:<18} [{ckey}] Conns={x['conns']:>4}({c_ratio*100:4.1f}% of med {med_c:.0f}) 1hN={x['n']:>4}({n_ratio*100:4.1f}% of med {med_n:.0f}) All={fmt_r(x['all'])} Load={x['load']:.2f}")

    low_healthy = [x for x in healthy if x["all"] is not None and x["all"] < 80.0]
    if low_healthy:
        print(f"\n--- 🟢 HEALTHY BUT BLENDED < 80% (HIGH ANDROID SHARE / BORDERLINE: {len(low_healthy)} nodes) ---")
        for x in sorted(low_healthy, key=lambda r: r["all"]):
            print(f"  {x['ip']:<15} {x['proto']:<11} {x['inst']:<18} age={x['age_h']:5.1f}h Conns={x['conns']:>4} All={fmt_r(x['all'])} xMTS={fmt_r(x['xm'])} iOS={fmt_r(x['ios'])}({x['ios_n']:>4}) And={fmt_r(x['and'])}({x['and_n']:>4}) AndSh={x['and_sh']:4.1f}% Load={x['load']:.2f}")


if __name__ == "__main__":
    main()
