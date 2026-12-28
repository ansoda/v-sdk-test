#!/usr/bin/env python3
"""Read-only EIP audit: compare Kaopu Cloud DescribeEips across all managed regions
(ger-frankfurt-1 + fr-marseille-1) against state/allocated_*.json.
Checks strict per-region and fleet invariants (FRA 82/80/2 + MRS 41/41/0 = Total 123/121/2, unbound=0, diff=0)
and verifies every registry's allocated_ips / active_allocations / retired_batches consistency.
"""
import json
import sys
from collections import Counter, defaultdict

import kaopu_common as C


def main():
    local_by_reg = defaultdict(set)
    local_main_reg = Counter()
    local_sec_reg = Counter()
    subnet_counts = Counter()
    hist_total = 0
    reg_errors = []

    for fn, path in C.iter_registry_files(active_only=False):
        with open(path, "r", encoding="utf-8") as f:
            reg = json.load(f)
        cidr = reg.get("cidr", fn)
        reg_region = reg.get("region_code") or C.REGION
        all_ips = set(reg.get("allocated_ips", []))
        act_list = reg.get("active_allocations", [])
        act_ips = {a["ip"] for a in act_list}
        ret_ips = {
            ip
            for bx in reg.get("retired_batches", [])
            for ip in (bx.get("ips") or bx.get("retired_ips") or [])
        }
        hist_total += len(all_ips)
        if act_ips & ret_ips:
            reg_errors.append(f"{fn}: overlap active & retired ({len(act_ips & ret_ips)})")
        if (act_ips | ret_ips) != all_ips:
            reg_errors.append(
                f"{fn}: union mismatch (active+retired={len(act_ips|ret_ips)} vs allocated={len(all_ips)})"
            )
        for a in act_list:
            ip = a["ip"]
            r = a.get("region_code") or reg_region
            local_by_reg[r].add(ip)
            subnet_counts[cidr] += 1
            if (a.get("bind_level") or "MAIN").upper() == "SECONDARY":
                local_sec_reg[r] += 1
            else:
                local_main_reg[r] += 1

    client = C.KaopuClient()
    cloud_by_reg, all_eips = client.list_all_eips_all_regions()

    print(f"STATE_DIR: {C.STATE_DIR}")
    print(f"HISTORICAL_IP_RECORDS: {hist_total} total IPs tracked across registries")

    all_ok = not reg_errors
    tot_local = tot_local_main = tot_local_sec = 0
    tot_cloud = tot_bound = tot_unbound = tot_cloud_main = tot_cloud_sec = tot_diff = 0

    for region in C.REGIONS:
        exp_tot, exp_main, exp_sec = C.REGION_EXPECTED[region]
        l_ips = local_by_reg[region]
        l_main, l_sec = local_main_reg[region], local_sec_reg[region]
        eips = cloud_by_reg.get(region, [])
        c_ips = {x.get("EipAddress") for x in eips if x.get("EipAddress")}
        unbound = [x.get("EipAddress") for x in eips if not x.get("InstanceUUID")]
        c_main = sum(1 for x in eips if (x.get("IpBindLevel") or "").upper() == "MAIN")
        c_sec = sum(1 for x in eips if (x.get("IpBindLevel") or "").upper() == "SECONDARY")
        only_cloud = sorted(c_ips - l_ips, key=C.ip_sort_key)
        only_local = sorted(l_ips - c_ips, key=C.ip_sort_key)
        diff = len(only_cloud) + len(only_local)

        tot_local += len(l_ips); tot_local_main += l_main; tot_local_sec += l_sec
        tot_cloud += len(eips); tot_bound += len(eips) - len(unbound); tot_unbound += len(unbound)
        tot_cloud_main += c_main; tot_cloud_sec += c_sec; tot_diff += diff

        reg_ok = (
            len(eips) == exp_tot
            and len(unbound) == 0
            and c_main == exp_main
            and c_sec == exp_sec
            and l_main == exp_main
            and l_sec == exp_sec
            and diff == 0
        )
        all_ok = all_ok and reg_ok
        print(
            f"REGION {region:<16}: cloud={len(eips)}/{len(eips)-len(unbound)}/{len(unbound)} "
            f"(MAIN={c_main}, SEC={c_sec}) | local={len(l_ips)} (MAIN={l_main}, SEC={l_sec}) | "
            f"diff={diff} | expected={exp_tot}/{exp_main}/{exp_sec} | {'OK' if reg_ok else 'FAIL'}"
        )
        if only_cloud:
            print(f"  ONLY_IN_CLOUD ({region}):", ", ".join(only_cloud))
        if only_local:
            print(f"  ONLY_IN_LOCAL ({region}):", ", ".join(only_local))
        if unbound:
            print(f"  UNBOUND_IPS ({region}):", ", ".join(unbound))

    print(
        f"LOCAL_REGISTRIES: active={tot_local} (MAIN={tot_local_main}, SEC={tot_local_sec}) | "
        + ", ".join(f"{k}={v}" for k, v in sorted(subnet_counts.items()))
    )
    print(
        f"CLOUD_EIPS_TOTAL: total={tot_cloud}, bound={tot_bound}, unbound={tot_unbound} "
        f"(MAIN={tot_cloud_main}, SEC={tot_cloud_sec}) | diff={tot_diff}"
    )
    if reg_errors:
        for e in reg_errors:
            print("REG_ERROR:", e)

    print("AUDIT_RESULT:", "PASS" if all_ok else "FAIL")
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
