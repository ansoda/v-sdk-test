#!/usr/bin/env python3
"""Monitor CPU, Memory, real-time NIC Bandwidth (60s), and Business Traffic (1h / 24h / Today UTC)
of the 60 unique Kaopu Cloud VMs via BI node_system_stats & traffic_rollup.
Reads registries from state/allocated_*.json and BI password from local config/bi_mysql_pwd via kaopu_common.
"""
import json
import math
import sys

import kaopu_common as C


def load_kaopu_inventory():
    main_vms = {}  # main_ip -> meta (unique MAIN VMs across FRA + MRS)
    active_ips = set()  # all active EIPs (MAIN + SECONDARY)
    all_hist_ips = set()  # all allocated_ips in active /24s (captures pre-swap traffic in 24h)
    for fn, path in C.iter_registry_files(active_only=True):
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        subnet = fn.replace("allocated_", "").replace(".json", "").replace("_", ".") + ".0/24"
        reg_region = d.get("region_code") or C.REGION
        for ip in d.get("allocated_ips", []):
            all_hist_ips.add(ip)
        for item in d.get("active_allocations", []):
            ip = item.get("ip") or item.get("eip_address") or item.get("public_ip")
            if not ip:
                continue
            active_ips.add(ip)
            all_hist_ips.add(ip)
            bind = (item.get("bind_level") or "MAIN").upper()
            if bind == "MAIN":
                main_vms[ip] = {
                    "ip": ip,
                    "region": item.get("region_code") or reg_region,
                    "subnet": subnet,
                    "instance_name": item.get("instance_name") or "-",
                    "style": item.get("style") or "-",
                }
    return main_vms, active_ips, all_hist_ips


def pct(vals, p):
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, math.ceil(len(s) * p / 100.0) - 1))
    return s[idx]


def fmt_bytes(b):
    tb = b / (1024 ** 4)
    if tb >= 1.0:
        return f"{tb:.2f} TB"
    gb = b / (1024 ** 3)
    return f"{gb:.1f} GB"


def summarize_cpu_mem(name, rows):
    if not rows:
        return f"  {name:<16s} cnt= 0"
    cpus = [r["cpu"] for r in rows]
    mems = [r["mem"] for r in rows]
    lds = [r["load1"] for r in rows]
    steals = [r["steal"] for r in rows]
    c70 = sum(1 for x in cpus if x >= 70.0)
    c80 = sum(1 for x in cpus if x >= 80.0)
    m75 = sum(1 for x in mems if x >= 75.0)
    m85 = sum(1 for x in mems if x >= 85.0)
    return (
        f"  {name:<16s} cnt={len(rows):2d} | "
        f"CPU avg={sum(cpus)/len(cpus):4.1f}% p90={pct(cpus,90):4.1f}% max={max(cpus):4.1f}% (steal={sum(steals)/len(steals):3.1f}% >=70:{c70} >=80:{c80}) | "
        f"MEM avg={sum(mems)/len(mems):4.1f}% p90={pct(mems,90):4.1f}% max={max(mems):4.1f}% (>=75:{m75} >=85:{m85}) | "
        f"load1 avg={sum(lds)/len(lds):4.2f}"
    )


def summarize_bw(name, rows):
    if not rows:
        return f"  {name:<16s} cnt= 0"
    txs = [r["tx_mbps"] for r in rows]
    rxs = [r["rx_mbps"] for r in rows]
    tx_sum_gbps = sum(txs) / 1000.0
    rx_sum_gbps = sum(rxs) / 1000.0
    return (
        f"  {name:<16s} cnt={len(rows):2d} | "
        f"TX sum={tx_sum_gbps:5.2f} Gbps avg={sum(txs)/len(txs):5.1f} Mbps p90={pct(txs,90):5.1f} max={max(txs):5.1f} | "
        f"RX sum={rx_sum_gbps:5.2f} Gbps avg={sum(rxs)/len(rxs):5.1f} Mbps"
    )


def main():
    vms, _active_ips, all_hist_ips = load_kaopu_inventory()
    if not vms:
        print("ERROR: no MAIN VMs found in state/allocated_*.json", file=sys.stderr)
        sys.exit(1)

    main_ips_sql = ",".join(f"'{ip}'" for ip in sorted(vms))
    hist_ips_sql = ",".join(f"'{ip}'" for ip in sorted(all_hist_ips))

    body = f"""
print("===STATS===")
print(q_raw("SELECT server, cpu_percent, memory_percent, disk_percent, load1, active_conns, UNIX_TIMESTAMP()-updated_at AS age_s, COALESCE(payload, '{{}}') FROM node_system_stats WHERE server IN ({main_ips_sql});"), end="")

print("===TRAFFIC_1H===")
print(q_raw("SELECT COUNT(DISTINCT server), COALESCE(SUM(upload_bytes),0), COALESCE(SUM(download_bytes),0), COALESCE(MIN(bucket_ts),0), COALESCE(MAX(bucket_ts),0) FROM traffic_rollup FORCE INDEX (idx_prune) WHERE grain=1 AND bucket_ts >= UNIX_TIMESTAMP()-3600 AND traffic_scope='node' AND server IN ({hist_ips_sql});"), end="")

print("===TRAFFIC_24H===")
print(q_raw("SELECT COUNT(DISTINCT server), COALESCE(SUM(upload_bytes),0), COALESCE(SUM(download_bytes),0), COALESCE(MIN(bucket_ts),0), COALESCE(MAX(bucket_ts),0) FROM traffic_rollup FORCE INDEX (idx_prune) WHERE grain=2 AND bucket_ts >= FLOOR(UNIX_TIMESTAMP()/3600)*3600 - 23*3600 AND traffic_scope='node' AND server IN ({hist_ips_sql});"), end="")

print("===TRAFFIC_TODAY_UTC===")
print(q_raw("SELECT COUNT(DISTINCT server), COALESCE(SUM(upload_bytes),0), COALESCE(SUM(download_bytes),0), UNIX_TIMESTAMP() - FLOOR(UNIX_TIMESTAMP()/86400)*86400 FROM traffic_rollup FORCE INDEX (idx_prune) WHERE grain=3 AND bucket_ts = FLOOR(UNIX_TIMESTAMP()/86400)*86400 AND traffic_scope='node' AND server IN ({hist_ips_sql});"), end="")
"""

    out = C.run_bastion_bi_script(body, timeout=60, retries=4, expect_substr="===STATS===")

    sections = {}
    cur = None
    for line in out.splitlines():
        if line.startswith("===") and line.endswith("==="):
            cur = line.strip("=")
            sections[cur] = []
        elif cur is not None and line.strip():
            sections[cur].append(line)

    rows = []
    seen = set()
    for line in sections.get("STATS", []):
        parts = line.split("\t")
        if len(parts) < 8:
            continue
        ip = parts[0]
        seen.add(ip)
        try:
            payload = json.loads(parts[7]) if parts[7] and parts[7] != "NULL" else {}
        except Exception:
            payload = {}
        cores = int(payload.get("cpu_cores") or 0)
        mem_total_gb = (payload.get("memory_total") or 0) / (1024 ** 3)
        mem_used_gb = (payload.get("memory_used") or 0) / (1024 ** 3)
        if cores >= 4 or mem_total_gb >= 6.0:
            spec = "4C8G"
        elif cores > 0 or mem_total_gb > 0:
            spec = "2C4G"
        else:
            spec = "UNK"
        sent_b = int(payload.get("sent_bytes") or 0)
        recv_b = int(payload.get("recv_bytes") or 0)
        # sirius ReportManager samples whole-NIC delta every 60s
        tx_mbps = sent_b * 8.0 / 60.0 / 1_000_000.0
        rx_mbps = recv_b * 8.0 / 60.0 / 1_000_000.0
        rows.append({
            "ip": ip,
            "region": vms[ip]["region"],
            "subnet": vms[ip]["subnet"],
            "name": vms[ip]["instance_name"],
            "spec": spec,
            "cores": cores,
            "cpu": float(parts[1]),
            "mem": float(parts[2]),
            "disk": float(parts[3]),
            "load1": float(parts[4]),
            "conns": int(parts[5]),
            "age_s": int(parts[6]),
            "steal": float(payload.get("cpu_steal_percent") or 0.0),
            "mem_used_gb": mem_used_gb,
            "mem_total_gb": mem_total_gb,
            "goroutines": int(payload.get("goroutines") or 0),
            "tx_mbps": tx_mbps,
            "rx_mbps": rx_mbps,
        })

    missing = sorted(set(vms.keys()) - seen)
    max_age = max((r["age_s"] for r in rows), default=-1)
    n_vms = len(vms)

    print(f"=== KAOPU {n_vms}-VM CPU & MEMORY SUMMARY (reported={len(rows)}/{n_vms}, max_age={max_age}s) ===")
    print(summarize_cpu_mem(f"ALL {n_vms} VMs", rows))
    print(summarize_cpu_mem("4C8G", [r for r in rows if r["spec"] == "4C8G"]))
    print(summarize_cpu_mem("2C4G", [r for r in rows if r["spec"] == "2C4G"]))

    print("--- BY REGION (unique MAIN VMs) ---")
    for reg in sorted({r["region"] for r in rows}):
        print(summarize_cpu_mem(reg, [r for r in rows if r["region"] == reg]))

    print("--- BY SUBNET (unique MAIN VMs) ---")
    for sub in sorted({r["subnet"] for r in rows}):
        print(summarize_cpu_mem(sub, [r for r in rows if r["subnet"] == sub]))

    print("--- TOP 5 CPU ---")
    for r in sorted(rows, key=lambda x: x["cpu"], reverse=True)[:5]:
        print(
            f"  {r['ip']:<15s} {r['spec']} {r['name']:<18s} CPU={r['cpu']:5.1f}% (steal={r['steal']:3.1f}%) "
            f"MEM={r['mem']:5.1f}% ({r['mem_used_gb']:.2f}/{r['mem_total_gb']:.1f}G) load1={r['load1']:4.2f} conns={r['conns']}"
        )

    print("--- TOP 5 MEM ---")
    for r in sorted(rows, key=lambda x: x["mem"], reverse=True)[:5]:
        print(
            f"  {r['ip']:<15s} {r['spec']} {r['name']:<18s} MEM={r['mem']:5.1f}% ({r['mem_used_gb']:.2f}/{r['mem_total_gb']:.1f}G) "
            f"CPU={r['cpu']:5.1f}% load1={r['load1']:4.2f} conns={r['conns']} gor={r['goroutines']}"
        )

    print(f"=== KAOPU {n_vms}-VM REAL-TIME NIC BANDWIDTH (60s window, reported={len(rows)}/{n_vms}) ===")
    print(summarize_bw(f"ALL {n_vms} VMs", rows))
    print(summarize_bw("4C8G", [r for r in rows if r["spec"] == "4C8G"]))
    print(summarize_bw("2C4G", [r for r in rows if r["spec"] == "2C4G"]))
    print("--- BANDWIDTH BY REGION (unique MAIN VMs) ---")
    for reg in sorted({r["region"] for r in rows}):
        print(summarize_bw(reg, [r for r in rows if r["region"] == reg]))
    print("--- BANDWIDTH BY SUBNET (unique MAIN VMs) ---")
    for sub in sorted({r["subnet"] for r in rows}):
        print(summarize_bw(sub, [r for r in rows if r["subnet"] == sub]))
    print("--- TOP 5 BANDWIDTH (NIC TX Mbps) ---")
    for r in sorted(rows, key=lambda x: x["tx_mbps"], reverse=True)[:5]:
        print(
            f"  {r['ip']:<15s} {r['spec']} {r['name']:<18s} TX={r['tx_mbps']:5.1f} Mbps RX={r['rx_mbps']:5.1f} Mbps "
            f"CPU={r['cpu']:5.1f}% MEM={r['mem']:5.1f}% conns={r['conns']}"
        )

    print(f"=== KAOPU FLEET BUSINESS TRAFFIC (traffic_rollup, client upload+download, incl. rotated IPs in {len(C.ACTIVE_SUBNET_FILES)} /24s) ===")
    if sections.get("TRAFFIC_1H"):
        ips_n, up_b, dn_b, min_ts, max_ts = [int(x) for x in sections["TRAFFIC_1H"][0].split("\t")]
        tot_b = up_b + dn_b
        span_s = max(60, (max_ts - min_ts + 60)) if max_ts >= min_ts and min_ts > 0 else 3600
        gbps = tot_b * 8.0 / span_s / 1e9
        mbps_avg = gbps * 1000.0 / n_vms
        print(
            f"  Last 1h ({span_s//60}m, {ips_n} IPs) : Total={fmt_bytes(tot_b)} (DL={fmt_bytes(dn_b)}, UL={fmt_bytes(up_b)}) | "
            f"Per-VM avg={fmt_bytes(tot_b/n_vms)}/h | Equiv BW={gbps:.2f} Gbps (avg {mbps_avg:.1f} Mbps/VM)"
        )
    if sections.get("TRAFFIC_24H"):
        ips_n, up_b, dn_b, min_ts, max_ts = [int(x) for x in sections["TRAFFIC_24H"][0].split("\t")]
        tot_b = up_b + dn_b
        span_h = max(1, ((max_ts - min_ts) // 3600) + 1) if max_ts >= min_ts and min_ts > 0 else 24
        gbps = tot_b * 8.0 / (span_h * 3600.0) / 1e9
        mbps_avg = gbps * 1000.0 / n_vms
        print(
            f"  Last 24h ({span_h}h, {ips_n} IPs): Total={fmt_bytes(tot_b)} (DL={fmt_bytes(dn_b)}, UL={fmt_bytes(up_b)}) | "
            f"Per-VM avg={fmt_bytes(tot_b/n_vms)}/24h | Equiv BW={gbps:.2f} Gbps (avg {mbps_avg:.1f} Mbps/VM)"
        )
    if sections.get("TRAFFIC_TODAY_UTC"):
        ips_n, up_b, dn_b, elapsed_s = [int(x) for x in sections["TRAFFIC_TODAY_UTC"][0].split("\t")]
        tot_b = up_b + dn_b
        elapsed_h = max(0.1, elapsed_s / 3600.0)
        gbps = tot_b * 8.0 / max(60, elapsed_s) / 1e9
        mbps_avg = gbps * 1000.0 / n_vms
        est_24h = tot_b * (24.0 / elapsed_h)
        print(
            f"  Today UTC ({elapsed_h:.1f}h, {ips_n} IPs): Total={fmt_bytes(tot_b)} (DL={fmt_bytes(dn_b)}, UL={fmt_bytes(up_b)}) | "
            f"Per-VM avg={fmt_bytes(tot_b/n_vms)} | Equiv BW={gbps:.2f} Gbps (avg {mbps_avg:.1f} Mbps/VM) | Est 24h~{fmt_bytes(est_24h)}"
        )

    if missing:
        print(f"--- MISSING FROM node_system_stats ({len(missing)}) ---: {', '.join(missing)}")


if __name__ == "__main__":
    main()
