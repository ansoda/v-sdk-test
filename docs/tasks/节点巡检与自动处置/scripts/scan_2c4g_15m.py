#!/usr/bin/env python3
"""15m early-warning scan across 45/130/135 subnets (30 active EIPs: 20x 2C4G + 10x upgraded 4C8G)."""
import json
import os

import kaopu_common as C
import report_abc_11 as R


def load_45_130_135_ips():
    ips = set()
    for fn in ("allocated_45_149_27.json", "allocated_130_78_24.json", "allocated_135_126_49.json"):
        p = os.path.join(C.STATE_DIR, fn)
        if not os.path.exists(p):
            continue
        with open(p, "r", encoding="utf-8") as f:
            d = json.load(f)
        for a in d.get("active_allocations", []):
            ips.add(a["ip"])
    return sorted(ips, key=C.ip_sort_key)


def main():
    ips = load_45_130_135_ips()
    data = R.query_bi(ips)
    nodes = data["nodes"]
    id_to_ip = {v["id"]: ip for ip, v in nodes.items()}
    s15 = R.agg_stats(data["s15"], id_to_ip)
    s60 = R.agg_stats(data["s60"], id_to_ip)

    rows = []
    for ip in ips:
        nd = nodes.get(ip)
        if not nd:
            rows.append((-1.0, f"  {ip:15s} MISSING_IN_BI"))
            continue
        b15 = s15[ip]
        b60 = s60[ip]
        n15, ok15 = b15["all_n"], b15["all_ok"]
        n60, ok60 = b60["all_n"], b60["all_ok"]
        r15 = (ok15 / n15 * 100.0) if n15 else -1.0
        r60 = (ok60 / n60 * 100.0) if n60 else -1.0
        if (n15 >= 10 and r15 < 82.0) or (n60 >= 20 and r60 < 82.0) or n15 == 0:
            line = (
                f"  {ip:15s} :{nd['port']:<4d} {nd['dmode']:20s} "
                f"conns={nd['conns']:4d} "
                f"15m={r15:5.1f}% (N={n15:4d} iOS={R.fpct(b15['ios_ok'], b15['ios_n'])} "
                f"And={R.fpct(b15['and_ok'], b15['and_n'])} "
                f"RT={R.fpct(b15['rt_ok'], b15['rt_n'])} MF={R.fpct(b15['mf_ok'], b15['mf_n'])} "
                f"BL={R.fpct(b15['bl_ok'], b15['bl_n'])} MTS={R.fpct(b15['mts_ok'], b15['mts_n'])}) | "
                f"60m={r60:5.1f}% (N={n60:4d})"
            )
            rows.append((r15, line))

    rows.sort(key=lambda x: x[0])
    print(f"45/130/135 active={len(ips)} live={len(nodes)}, shown(<82% or N=0): {len(rows)}")
    for _, ln in rows:
        print(ln)


if __name__ == "__main__":
    main()
