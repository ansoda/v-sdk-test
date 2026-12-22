#!/usr/bin/env python3
"""Read-only EIP audit: compare Kaopu Cloud DescribeEips against state/allocated_*.json.
Checks strict invariant: total=62, bound=62, unbound=0, MAIN=60, SECONDARY=2, diff=0,
and verifies every registry's allocated_ips / active_allocations / retired_batches consistency.
"""
import json
import sys
from collections import Counter

import kaopu_common as C


def main():
    local_ips = set()
    local_main = local_sec = 0
    subnet_counts = Counter()
    hist_total = 0
    reg_errors = []

    for fn, path in C.iter_registry_files(active_only=False):
        with open(path, "r", encoding="utf-8") as f:
            reg = json.load(f)
        cidr = reg.get("cidr", fn)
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
            local_ips.add(ip)
            subnet_counts[cidr] += 1
            if (a.get("bind_level") or "MAIN").upper() == "SECONDARY":
                local_sec += 1
            else:
                local_main += 1

    client = C.KaopuClient()
    eips = client.list_all_eips()
    cloud_ips = {x.get("EipAddress") for x in eips if x.get("EipAddress")}
    unbound = [x.get("EipAddress") for x in eips if not x.get("InstanceUUID")]
    cloud_main = sum(1 for x in eips if (x.get("IpBindLevel") or "").upper() == "MAIN")
    cloud_sec = sum(1 for x in eips if (x.get("IpBindLevel") or "").upper() == "SECONDARY")
    only_cloud = sorted(cloud_ips - local_ips, key=C.ip_sort_key)
    only_local = sorted(local_ips - cloud_ips, key=C.ip_sort_key)
    diff = len(only_cloud) + len(only_local)

    print(f"STATE_DIR: {C.STATE_DIR}")
    print(f"HISTORICAL_IP_RECORDS: {hist_total} total IPs tracked across registries")
    print(
        f"LOCAL_REGISTRIES: active={len(local_ips)} (MAIN={local_main}, SEC={local_sec}) | "
        + ", ".join(f"{k}={v}" for k, v in sorted(subnet_counts.items()))
    )
    print(
        f"CLOUD_EIPS: total={len(eips)}, bound={len(eips)-len(unbound)}, unbound={len(unbound)} "
        f"(MAIN={cloud_main}, SEC={cloud_sec}) | diff={diff}"
    )
    if only_cloud:
        print("ONLY_IN_CLOUD:", ", ".join(only_cloud))
    if only_local:
        print("ONLY_IN_LOCAL:", ", ".join(only_local))
    if unbound:
        print("UNBOUND_IPS:", ", ".join(unbound))
    if reg_errors:
        for e in reg_errors:
            print("REG_ERROR:", e)

    ok = (
        len(eips) == 62
        and len(unbound) == 0
        and cloud_main == 60
        and cloud_sec == 2
        and local_main == 60
        and local_sec == 2
        and diff == 0
        and not reg_errors
    )
    print("AUDIT_RESULT:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
