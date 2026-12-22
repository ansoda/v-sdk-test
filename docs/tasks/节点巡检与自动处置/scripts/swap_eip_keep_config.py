#!/usr/bin/env python3
"""Swap MAIN EIP on specified Kaopu servers to fresh same-subnet IPs (never reusing any IP
in state/allocated_*.json), keeping /etc/sirius/config*.json intact, atomically updating
state/allocated_*.json, fixing BI DE/Frankfurt metadata, checking RU delivery assignment,
and auditing cloud DescribeEips vs state/allocated_*.json (62/62/0 MAIN=60 SEC=2 diff=0).
"""
import argparse
import json
import os
import subprocess
import time
import uuid

import kaopu_common as C


def ip_to_cidr(ip):
    a, b, c, _ = ip.split(".")
    return f"{a}.{b}.{c}.0/24"


def cidr_meta(cidr):
    prefix = cidr.rsplit(".", 1)[0]
    reg_path = os.path.join(C.STATE_DIR, f"allocated_{prefix.replace('.', '_')}.json")
    return prefix, reg_path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True)
    ap.add_argument("--reason", required=True)
    ap.add_argument("--ips", nargs="+", required=True)
    ap.add_argument("--skip-pre", action="store_true")
    args = ap.parse_args()

    client = C.KaopuClient()

    # Load active entries from state/allocated_*.json
    items = []
    for old_ip in args.ips:
        cidr = ip_to_cidr(old_ip)
        prefix, reg_path = cidr_meta(cidr)
        with open(reg_path, "r", encoding="utf-8") as f:
            reg = json.load(f)
        act = next(a for a in reg["active_allocations"] if a["ip"] == old_ip)
        bind_level = (act.get("bind_level") or "MAIN").upper()
        if bind_level != "MAIN":
            raise RuntimeError(f"Refusing to swap non-MAIN IP {old_ip} (bind_level={bind_level})")
        items.append({
            "old_ip": old_ip, "cidr": cidr, "prefix": prefix, "reg_path": reg_path,
            "old_eip_id": act["eip_id"], "instance_id": act["instance_id"],
            "instance_name": act["instance_name"], "bwp_id": act.get("bandwidth_package_id") or C.BWP_ID,
            "style": act.get("style", ""), "port": act.get("port", 2083),
            "sni": act.get("sni", "-"), "fp": act.get("fp", "-"),
        })

    # Ensure tag="vless-in" and stop sirius on each VM before swapping EIP
    if not args.skip_pre:
        for it in items:
            ip = it["old_ip"]
            cmd = r"""python3 - <<'EOF'
import json, os, subprocess
for p in ("/etc/sirius/config.json", "/etc/sirius/config.outbounds.tmpl.json", "/etc/sirius/config.outbounds.json"):
    d = json.load(open(p))
    if "inbounds" in d:
        d["inbounds"][0]["tag"] = "vless-in"
    if "outbounds" in d and d["outbounds"]:
        if p.endswith("config.json"):
            d["outbounds"][0]["tag"] = "direct"
        else:
            d["outbounds"][0]["tag"] = "vless-in"
    with open(p, "w") as f:
        json.dump(d, f, indent=2)
    os.chmod(p, 0o600)
ck = subprocess.run(["/usr/bin/sirius", "check", "-D", "/etc/sirius", "-c", "/etc/sirius/config.json"], capture_output=True, text=True)
if ck.returncode != 0:
    raise RuntimeError(ck.stderr or ck.stdout)
subprocess.run(["systemctl", "stop", "sirius"], check=True)
print("PRE_STOP_OK")
EOF"""
            p = subprocess.run(
                ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                 "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=8", f"root@{ip}", cmd],
                capture_output=True, text=True, timeout=25,
            )
            if p.returncode != 0 or "PRE_STOP_OK" not in p.stdout:
                raise RuntimeError(f"pre-stop failed on {ip}: {p.stdout} {p.stderr}")
            print(f"[PRE {it['instance_name']}] {ip} retagged vless-in & stopped sirius OK", flush=True)

    done = []
    for idx, it in enumerate(items, 1):
        tag = f"[{idx:02d}/{len(items):02d} {it['instance_name']}]"
        old_eip, old_ip, inst_id, bwp_id = it["old_eip_id"], it["old_ip"], it["instance_id"], it["bwp_id"]

        # 1. Unassociate old EIP
        try:
            e = client.describe_eip(old_eip)
        except C.ApiError as ae:
            if ae.code == "EipHasDeleted":
                e = {"EipStatus": "DELETED"}
            else:
                raise
        if e.get("InstanceUUID") and e.get("EipStatus") == "AVAILABLE" and C.idle(e.get("EipPendingStatus")):
            for att in range(12):
                try:
                    client.call("UnassociateEip", {"EipUUID": old_eip, "InstanceUUID": e["InstanceUUID"]})
                    break
                except C.ApiError as ae:
                    if ae.code in ("IncorrectInstanceStatus", "IncorrectEipStatus", "UnassociateEipFail") and att < 11:
                        time.sleep(5)
                        x = client.describe_eip(old_eip)
                        if not x.get("InstanceUUID") or not C.idle(x.get("EipPendingStatus")):
                            break
                        continue
                    raise
        if e.get("InstanceUUID") or not C.idle(e.get("EipPendingStatus")):
            def unassoc_done():
                x = client.describe_eip(old_eip)
                return x if ((not x.get("InstanceUUID")) and x.get("EipStatus") == "AVAILABLE" and C.idle(x.get("EipPendingStatus"))) else None
            C.wait_until(f"UnassociateEip {old_ip}", unassoc_done, timeout=240)
        print(f"{tag} 1/6 unbound old {old_ip}", flush=True)

        # 2. Remove from BWP
        def wait_bwp_ready():
            b = client.describe_bwp(C.BWP_ID)
            return b if (b.get("Status") == "AVAILABLE" and C.idle(b.get("PendingStatus"))) else None

        bwp = C.wait_until(f"BWP ready {old_ip}", wait_bwp_ready, timeout=240)
        if C.bwp_entry(bwp, old_eip) is not None:
            time.sleep(2)
            for att in range(10):
                try:
                    client.call("RemoveBandwidthPackageIp", {"BwpUUID": C.BWP_ID, "EipUUID": old_eip})
                    break
                except C.ApiError as ae:
                    if ae.code == "IncorrectEipStatus" and att < 9:
                        time.sleep(4)
                        continue
                    raise
            def removed():
                b = client.describe_bwp(C.BWP_ID)
                if b.get("Status") != "AVAILABLE" or not C.idle(b.get("PendingStatus")) or C.bwp_entry(b, old_eip) is not None:
                    return None
                x = client.describe_eip(old_eip)
                return x if (x.get("EipStatus") == "AVAILABLE" and C.idle(x.get("EipPendingStatus"))) else None
            C.wait_until(f"RemoveBandwidthPackageIp {old_ip}", removed, timeout=240)
        print(f"{tag} 2/6 removed old {old_ip} from BWP", flush=True)

        # 3. Unsubscribe + Release old EIP
        try:
            e = client.describe_eip(old_eip)
        except C.ApiError as ae:
            if ae.code == "EipHasDeleted":
                e = {"EipStatus": "DELETED"}
            else:
                raise
        if e.get("EipStatus") == "AVAILABLE":
            time.sleep(3)
            for attempt in range(8):
                try:
                    client.call("UnsubscribeEip", {"EipUUID": old_eip, "ClientToken": str(uuid.uuid4())})
                    break
                except C.ApiError as ae:
                    if ae.code == "ResourceNotAllowToUnsubscribe" and attempt < 7:
                        time.sleep(5)
                        continue
                    if ae.code in ("EipHasDeleted", "InvalidEipStatus"):
                        break
                    raise
            def expired():
                try:
                    x = client.describe_eip(old_eip)
                except C.ApiError as ae:
                    if ae.code == "EipHasDeleted":
                        return "DELETED"
                    raise
                st = x.get("EipStatus")
                return st if (st in ("EXPIRED", "DELETED") and C.idle(x.get("EipPendingStatus"))) else None
            st = C.wait_until(f"UnsubscribeEip {old_ip}", expired, timeout=240)
        else:
            st = e.get("EipStatus")
        if st == "EXPIRED":
            try:
                client.call("ReleaseEip", {"EipUUID": old_eip})
            except C.ApiError as ae:
                if ae.code != "EipHasDeleted":
                    raise
            dl = time.monotonic() + 45
            while time.monotonic() < dl:
                try:
                    if client.describe_eip(old_eip).get("EipStatus") == "DELETED":
                        break
                except C.ApiError as ae:
                    if ae.code == "EipHasDeleted":
                        break
                    raise
                time.sleep(3)
        print(f"{tag} 3/6 retired old {old_ip}", flush=True)

        # 4. Allocate fresh dispersed IP (strictly never in reg["allocated_ips"])
        with open(it["reg_path"], "r", encoding="utf-8") as f:
            reg = json.load(f)
        used = set(reg["allocated_ips"])
        avail = []
        for _av_try in range(4):
            avail_res = client.call(
                "DescribeAvailableIps",
                {"RegionCode": C.REGION, "CidrBlock": it["cidr"], "BandwidthType": "BGP"},
                timeout=45,
            )
            avail = [x for x in (avail_res.get("Data") or []) if x not in used]
            if avail:
                break
            print(f"  [avail-retry {_av_try+1}/4] empty DescribeAvailableIps for {it['cidr']}", flush=True)
            time.sleep(5)
        active_last = [int(a["ip"].split(".")[-1]) for a in reg["active_allocations"]]
        avail.sort(key=lambda ip: min((abs(int(ip.split(".")[-1]) - x) for x in active_last), default=255), reverse=True)
        print(f"{tag} 4/6 candidate pool: {len(avail)} fresh IPs in {it['cidr']}", flush=True)
        new_ip, new_eip = None, None
        for cand in avail[:15]:
            try:
                ares = client.call("AllocateEip", {
                    "RegionCode": C.REGION, "CidrBlock": it["cidr"], "IpAddress": cand,
                    "Bandwidth": C.ALLOC_MBPS, "BandwidthType": "BGP",
                    "InstanceChargeType": "POST_PAID", "InternetChargeType": "PAY_BY_TRAFFIC",
                    "EipSeries": "Normal", "BillingCycle": "DAY", "Period": "1",
                    "ClientToken": str(uuid.uuid4()),
                })
                new_eip = ares["EipUUID"]
                time.sleep(3)
                dl = time.monotonic() + 150
                ok = False
                while time.monotonic() < dl:
                    try:
                        ex = client.describe_eip(new_eip)
                        if ex.get("EipAddress") == cand and ex.get("EipStatus") == "AVAILABLE" and C.idle(ex.get("EipPendingStatus")):
                            ok = True
                            break
                    except C.ApiError as ae:
                        if ae.code == "AvailableEipNotFound":
                            pass
                        elif ae.code == "EipCreateFailed":
                            print(f"  [alloc-fail] {cand}: EipCreateFailed", flush=True)
                            break
                        else:
                            raise
                    time.sleep(3)
                if ok:
                    new_ip = cand
                    break
            except C.ApiError as ae:
                if ae.code in ("NoAvailableIp", "EipCreateFailed"):
                    print(f"  [alloc-retry] {cand}: {ae.code}", flush=True)
                    time.sleep(3)
                    continue
                raise
        if not new_ip:
            raise RuntimeError(f"Failed to allocate fresh IP in {it['cidr']}")
        it["new_ip"], it["new_eip_id"] = new_ip, new_eip
        print(f"{tag} 4/6 allocated {new_ip} OK", flush=True)

        # 5. Add to BWP 3000M
        bwp = C.wait_until(f"BWP ready add {new_ip}", wait_bwp_ready, timeout=240)
        if C.bwp_entry(bwp, new_eip) is None:
            client.call("AddBandwidthPackageIp", {"BwpUUID": C.BWP_ID, "EipUUID": new_eip})
            def added():
                b = client.describe_bwp(C.BWP_ID)
                if b.get("Status") == "AVAILABLE" and C.idle(b.get("PendingStatus")) and C.bwp_entry(b, new_eip) is not None:
                    x = client.describe_eip(new_eip)
                    if x.get("EipStatus") == "AVAILABLE" and C.idle(x.get("EipPendingStatus")):
                        return b
                return None
            bwp = C.wait_until(f"AddBandwidthPackageIp {new_ip}", added, timeout=240)
        ent = C.bwp_entry(bwp, new_eip)
        if not ent or ent.get("Bandwidth") != C.BWP_MBPS:
            client.call("ModifyBandwidthPackageIpSpec", {"BwpUUID": C.BWP_ID, "EipUUID": new_eip, "Bandwidth": C.BWP_MBPS})
            def spec_ok():
                b = client.describe_bwp(C.BWP_ID)
                m = C.bwp_entry(b, new_eip)
                if b.get("Status") == "AVAILABLE" and C.idle(b.get("PendingStatus")) and m and m.get("Bandwidth") == C.BWP_MBPS:
                    x = client.describe_eip(new_eip)
                    if x.get("EipStatus") == "AVAILABLE" and C.idle(x.get("EipPendingStatus")):
                        return b
                return None
            C.wait_until(f"ModifyBandwidthPackageIpSpec {new_ip}", spec_ok, timeout=240)
        print(f"{tag} 5/6 BWP 3000M OK", flush=True)

        # 6. Bind MAIN
        client.call("AssociateEip", {"EipUUID": new_eip, "InstanceUUID": inst_id, "EipBindLevel": "MAIN"})
        def assoc_done():
            x = client.describe_eip(new_eip)
            if x.get("InstanceUUID") == inst_id and x.get("IpBindLevel") == "MAIN" and C.idle(x.get("EipPendingStatus")):
                return x
            return None
        C.wait_until(f"AssocMAIN {new_ip}", assoc_done, timeout=180)
        print(f"{tag} 6/6 MAIN bound OK -> updating registry & starting sirius on {new_ip}", flush=True)

        # Update registry atomically
        now_s = C.cst_now()
        with open(it["reg_path"], "r", encoding="utf-8") as f:
            reg = json.load(f)
        batches = reg.setdefault("retired_batches", [])
        b = next((x for x in batches if x.get("label") == args.label), None)
        if b is None:
            batches.append({"label": args.label, "retired_at": now_s, "reason": args.reason, "ips": [old_ip]})
        else:
            if old_ip not in b["ips"]:
                b["ips"].append(old_ip)
            b["retired_at"] = now_s
        new_active = [a for a in reg["active_allocations"] if a["ip"] != old_ip]
        new_active.append({
            "ip": new_ip, "eip_id": new_eip, "instance_id": inst_id, "instance_name": it["instance_name"],
            "bind_level": "MAIN", "bandwidth_package_id": bwp_id, "bandwidth_mbps": 3000,
            "allocated_at": now_s, "style": it["style"], "port": it["port"], "fp": it["fp"], "sni": it["sni"],
            "replaced_ip": old_ip, "rotation_label": args.label,
        })
        new_active.sort(key=lambda a: C.ip_sort_key(a["ip"]))
        all_ips = sorted(set(reg["allocated_ips"]) | {new_ip}, key=C.ip_sort_key)
        ret_set = {ip for bx in batches for ip in (bx.get("ips") or bx.get("retired_ips") or [])}
        act_set = {a["ip"] for a in new_active}
        assert len(ret_set & act_set) == 0 and (ret_set | act_set == set(all_ips)), "registry set invariant violated"
        reg.update({
            "updated_at": now_s, "allocated_ips": all_ips, "allocated_count": len(all_ips),
            "active_count": len(new_active), "retired_count": len(ret_set), "active_allocations": new_active,
        })
        C.atomic_write_json(it["reg_path"], reg)

        # Start sirius over SSH on new IP
        deadline = time.monotonic() + 180
        started = False
        while time.monotonic() < deadline:
            p = subprocess.run(
                ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                 "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=6", f"root@{new_ip}",
                 "systemctl start sirius && sleep 3 && systemctl is-active sirius"],
                capture_output=True, text=True, timeout=20,
            )
            if p.returncode == 0 and "active" in p.stdout:
                started = True
                break
            time.sleep(3)
        if not started:
            raise RuntimeError(f"Failed to start sirius on {new_ip}")
        print(f"{tag} READY {old_ip} -> {new_ip}:{it['port']} ({it['style']})", flush=True)
        done.append(it)

    # Wait 12s, fix DE/Frankfurt in BI, verify RU node_delivery_assignments & EIP audit
    time.sleep(12)
    ips_sql = ",".join(f"'{it['new_ip']}'" for it in done)
    bi_body = f"""
q('''
UPDATE nodes
SET country_code='DE', country_name='Germany', region_name='Hesse', city_name='Frankfurt',
    latitude=50.1109, longitude=8.6821,
    name=CASE WHEN name LIKE 'DE-%' THEN name ELSE CONCAT('DE-vless-', RIGHT(REPLACE(server,'.',''), 6)) END
WHERE server IN ({ips_sql}) AND status=10
''')
print("=== BI NODES REGISTERED ===")
for r in q('''
SELECT server, port, status, health, country_code, city_name, delivery_mode,
       COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config, '$.tls.server_name')), '-'),
       COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config, '$.tls.utls.fingerprint')), '-'),
       COALESCE(JSON_EXTRACT(config, '$.custom_info_required'), 'false')
FROM nodes WHERE server IN ({ips_sql}) AND status=10 ORDER BY server
'''):
    print(" ", "\\t".join(r))

ru = []
for _ in range(8):
    ru = q("SELECT country_key, server, report_key, delivery_mode, COALESCE(tls_server_name,'-') FROM node_delivery_assignments WHERE server IN ({ips_sql}) AND country_key='RU' ORDER BY server")
    if len(ru) == {len(done)}:
        break
    time.sleep(5)
print(f"=== RU DELIVERY ASSIGNMENTS ({{len(ru)}}/{len(done)}) ===")
for r in ru:
    print(" ", "\\t".join(r))
"""
    print(C.run_bastion_bi_script(bi_body, timeout=90), flush=True)

    # Audit local registries vs cloud DescribeEips
    local_ips = set()
    main_cnt = sec_cnt = 0
    for _cidr, a in C.load_active_allocations(active_only=False):
        local_ips.add(a["ip"])
        if (a.get("bind_level") or "MAIN").upper() == "SECONDARY":
            sec_cnt += 1
        else:
            main_cnt += 1
    eips = client.list_all_eips()
    cloud_ips = {x.get("EipAddress") for x in eips if x.get("EipAddress")}
    unbound = [x for x in eips if not x.get("InstanceUUID")]
    cloud_main = sum(1 for x in eips if (x.get("IpBindLevel") or "").upper() == "MAIN")
    cloud_sec = sum(1 for x in eips if (x.get("IpBindLevel") or "").upper() == "SECONDARY")
    diff = len(local_ips ^ cloud_ips)
    print(
        f"FINAL KAOPU EIP AUDIT: total={len(eips)}, bound={len(eips)-len(unbound)}, unbound={len(unbound)}, "
        f"cloud(MAIN={cloud_main}, SEC={cloud_sec}), local(total={len(local_ips)}, MAIN={main_cnt}, SEC={sec_cnt}), diff={diff}",
        flush=True,
    )
    if diff or len(unbound) or len(eips) != 62 or cloud_main != 60 or cloud_sec != 2:
        raise RuntimeError("FINAL EIP AUDIT DEVIATION DETECTED")


if __name__ == "__main__":
    main()
