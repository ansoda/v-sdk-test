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
    ap.add_argument("--target-cidr", default="", help="Optional destination /24 CIDR for cross-subnet migration")
    ap.add_argument("--avoid-ips", default="", help="Optional comma-separated IPs to avoid allocating (e.g. stale RU protocol assignments)")
    ap.add_argument("--skip-pre", action="store_true")
    args = ap.parse_args()
    avoid_ips = {x.strip() for x in args.avoid_ips.split(",") if x.strip()}

    client = C.KaopuClient()

    # Load active entries from state/allocated_*.json
    items = []
    for old_ip in args.ips:
        old_cidr = ip_to_cidr(old_ip)
        old_prefix, old_reg_path = cidr_meta(old_cidr)
        target_cidr = args.target_cidr or old_cidr
        target_prefix, target_reg_path = cidr_meta(target_cidr)
        with open(old_reg_path, "r", encoding="utf-8") as f:
            reg = json.load(f)
        act = next(a for a in reg["active_allocations"] if a["ip"] == old_ip)
        bind_level = (act.get("bind_level") or "MAIN").upper()
        if bind_level != "MAIN":
            raise RuntimeError(f"Refusing to swap non-MAIN IP {old_ip} (bind_level={bind_level})")
        region_code = act.get("region_code") or reg.get("region_code") or C.REGION
        bwp_id = act.get("bandwidth_package_id") or reg.get("bandwidth_package_id") or C.REGION_BWP.get(region_code, C.BWP_ID)
        style = act.get("style", "")
        if target_cidr != old_cidr:
            first_oct = target_cidr.split(".")[0]
            if region_code == "fr-marseille-1":
                style = f"MRS-{first_oct}-B2-gRPC-{act.get('port', 2083)}"
            elif "-B2-gRPC-" in style:
                style = f"{first_oct}-B2-gRPC-{act.get('port', 2083)}"
        items.append({
            "old_ip": old_ip, "old_cidr": old_cidr, "old_prefix": old_prefix, "old_reg_path": old_reg_path,
            "cidr": target_cidr, "prefix": target_prefix, "reg_path": target_reg_path,
            "region_code": region_code,
            "old_eip_id": act["eip_id"], "instance_id": act["instance_id"],
            "instance_name": act["instance_name"], "bwp_id": bwp_id,
            "style": style, "port": act.get("port", 2083),
            "sni": act.get("sni", "-"), "fp": act.get("fp", "-"),
            "cloud_instance_name": act.get("cloud_instance_name"),
            "private_ip": act.get("private_ip"),
            "zone_code": act.get("zone_code"),
            "eip_series": act.get("eip_series") or "Normal",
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
        eip_series = e.get("EipSeries") or it.get("eip_series") or "Normal"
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
            b = client.describe_bwp(bwp_id)
            return b if (b.get("Status") == "AVAILABLE" and C.idle(b.get("PendingStatus"))) else None

        bwp = C.wait_until(f"BWP ready {old_ip}", wait_bwp_ready, timeout=240)
        if C.bwp_entry(bwp, old_eip) is not None:
            time.sleep(2)
            for att in range(15):
                try:
                    client.call("RemoveBandwidthPackageIp", {"BwpUUID": bwp_id, "EipUUID": old_eip})
                    break
                except C.ApiError as ae:
                    if ae.code == "IncorrectEipStatus" and att < 14:
                        time.sleep(4)
                        continue
                    if ae.code == "InvalidBwpIpFrequently" and att < 14:
                        print(f"{tag} BWP remove cooldown ({ae.code}), sleeping 25s ({att+1}/15)...", flush=True)
                        time.sleep(25)
                        continue
                    raise
            def removed():
                b = client.describe_bwp(bwp_id)
                if b.get("Status") != "AVAILABLE" or not C.idle(b.get("PendingStatus")) or C.bwp_entry(b, old_eip) is not None:
                    return None
                x = client.describe_eip(old_eip)
                return x if (x.get("EipStatus") == "AVAILABLE" and C.idle(x.get("EipPendingStatus"))) else None
            C.wait_until(f"RemoveBandwidthPackageIp {old_ip}", removed, timeout=240)
        print(f"{tag} 2/6 removed old {old_ip} from BWP", flush=True)

        # 3. Unsubscribe + Release old EIP
        def old_ready_to_retire():
            try:
                x = client.describe_eip(old_eip)
            except C.ApiError as ae:
                if ae.code == "EipHasDeleted":
                    return {"EipStatus": "DELETED"}
                raise
            st_x = x.get("EipStatus")
            if st_x in ("AVAILABLE", "EXPIRED", "DELETED") and C.idle(x.get("EipPendingStatus")):
                return x
            return None

        e = C.wait_until(f"EipReadyRetire {old_ip}", old_ready_to_retire, timeout=180)
        if e.get("EipStatus") == "AVAILABLE":
            time.sleep(3)
            for attempt in range(8):
                try:
                    client.call("UnsubscribeEip", {"EipUUID": old_eip, "ClientToken": str(uuid.uuid4())})
                    break
                except C.ApiError as ae:
                    if ae.code in ("ResourceNotAllowToUnsubscribe", "InvalidEipStatus") and attempt < 7:
                        time.sleep(5)
                        continue
                    if ae.code == "EipHasDeleted":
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

        # 4. Allocate fresh dispersed IP (strictly never in target reg["allocated_ips"])
        if os.path.exists(it["reg_path"]):
            with open(it["reg_path"], "r", encoding="utf-8") as f:
                reg = json.load(f)
        else:
            reg = {
                "cidr": it["cidr"],
                "region_code": it["region_code"],
                "bandwidth_package_id": bwp_id,
                "ip_pool_type": "byoip_announced",
                "updated_at": C.cst_now(),
                "policy": f"Append-only registry of all {it['cidr']} IPs ever allocated on Kaopu Cloud ({it['region_code']}). Do NOT re-allocate any IP listed in allocated_ips.",
                "allocated_count": 0,
                "active_count": 0,
                "retired_count": 0,
                "allocated_ips": [],
                "active_allocations": [],
                "retired_batches": [],
            }
        used = set(reg["allocated_ips"]) | avoid_ips
        avail = []
        for _av_try in range(4):
            avail_res = client.call(
                "DescribeAvailableIps",
                {"RegionCode": it["region_code"], "CidrBlock": it["cidr"], "BandwidthType": "BGP"},
                timeout=45,
            )
            avail = [x for x in (avail_res.get("Data") or []) if x not in used]
            if avail:
                break
            print(f"  [avail-retry {_av_try+1}/4] empty DescribeAvailableIps for {it['cidr']}", flush=True)
            time.sleep(5)
        active_last = [int(a["ip"].split(".")[-1]) for a in reg["active_allocations"]]
        if active_last:
            avail.sort(key=lambda ip: min(abs(int(ip.split(".")[-1]) - x) for x in active_last), reverse=True)
        else:
            avail.sort(key=lambda ip: abs(int(ip.split(".")[-1]) - 15))
        print(f"{tag} 4/6 candidate pool: {len(avail)} fresh IPs in {it['cidr']}", flush=True)
        new_ip, new_eip = None, None
        for cand in avail[:15]:
            try:
                ares = client.call("AllocateEip", {
                    "RegionCode": it["region_code"], "CidrBlock": it["cidr"], "IpAddress": cand,
                    "Bandwidth": C.ALLOC_MBPS, "BandwidthType": "BGP",
                    "InstanceChargeType": "POST_PAID", "InternetChargeType": "PAY_BY_TRAFFIC",
                    "EipSeries": eip_series, "BillingCycle": "DAY", "Period": "1",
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
            client.call("AddBandwidthPackageIp", {"BwpUUID": bwp_id, "EipUUID": new_eip})
            def added():
                b = client.describe_bwp(bwp_id)
                if b.get("Status") == "AVAILABLE" and C.idle(b.get("PendingStatus")) and C.bwp_entry(b, new_eip) is not None:
                    x = client.describe_eip(new_eip)
                    if x.get("EipStatus") == "AVAILABLE" and C.idle(x.get("EipPendingStatus")):
                        return b
                return None
            bwp = C.wait_until(f"AddBandwidthPackageIp {new_ip}", added, timeout=240)
        ent = C.bwp_entry(bwp, new_eip)
        if not ent or ent.get("Bandwidth") != C.BWP_MBPS:
            client.call("ModifyBandwidthPackageIpSpec", {"BwpUUID": bwp_id, "EipUUID": new_eip, "Bandwidth": C.BWP_MBPS})
            def spec_ok():
                b = client.describe_bwp(bwp_id)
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

        # Update registry atomically (supports both same-subnet and cross-subnet migration)
        now_s = C.cst_now()
        new_entry = {
            "ip": new_ip, "eip_id": new_eip, "instance_id": inst_id, "instance_name": it["instance_name"],
            "region_code": it["region_code"],
            "bind_level": "MAIN", "bandwidth_package_id": bwp_id, "bandwidth_mbps": 3000,
            "allocated_at": now_s, "style": it["style"], "port": it["port"], "fp": it["fp"], "sni": it["sni"],
            "replaced_ip": old_ip, "rotation_label": args.label,
        }
        if it.get("cloud_instance_name"):
            new_entry["cloud_instance_name"] = it["cloud_instance_name"]
        if it.get("private_ip"):
            new_entry["private_ip"] = it["private_ip"]
        if it.get("zone_code"):
            new_entry["zone_code"] = it["zone_code"]
        if eip_series and eip_series != "Normal":
            new_entry["eip_series"] = eip_series

        if it["old_reg_path"] == it["reg_path"]:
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
            new_active.append(new_entry)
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
        else:
            # 1) Retire old_ip in source subnet registry
            with open(it["old_reg_path"], "r", encoding="utf-8") as f:
                old_reg = json.load(f)
            old_batches = old_reg.setdefault("retired_batches", [])
            ob = next((x for x in old_batches if x.get("label") == args.label), None)
            if ob is None:
                old_batches.append({
                    "label": args.label, "retired_at": now_s, "reason": args.reason,
                    "target_cidr": it["cidr"], "ips": [old_ip],
                })
            else:
                if old_ip not in ob["ips"]:
                    ob["ips"].append(old_ip)
                ob["retired_at"] = now_s
            old_active = [a for a in old_reg["active_allocations"] if a["ip"] != old_ip]
            old_all = sorted(set(old_reg["allocated_ips"]), key=C.ip_sort_key)
            old_ret_set = {ip for bx in old_batches for ip in (bx.get("ips") or bx.get("retired_ips") or [])}
            old_act_set = {a["ip"] for a in old_active}
            assert len(old_ret_set & old_act_set) == 0 and (old_ret_set | old_act_set == set(old_all)), "old registry set invariant violated"
            old_reg.update({
                "updated_at": now_s, "allocated_ips": old_all, "allocated_count": len(old_all),
                "active_count": len(old_active), "retired_count": len(old_ret_set), "active_allocations": old_active,
            })
            C.atomic_write_json(it["old_reg_path"], old_reg)

            # 2) Record new_ip in target subnet registry
            if os.path.exists(it["reg_path"]):
                with open(it["reg_path"], "r", encoding="utf-8") as f:
                    new_reg = json.load(f)
            else:
                new_reg = {
                    "cidr": it["cidr"],
                    "region_code": it["region_code"],
                    "bandwidth_package_id": bwp_id,
                    "ip_pool_type": "byoip_announced",
                    "updated_at": now_s,
                    "policy": f"Append-only registry of all {it['cidr']} IPs ever allocated on Kaopu Cloud ({it['region_code']}, own announced subnet). Do NOT re-allocate any IP listed in allocated_ips.",
                    "allocated_count": 0,
                    "active_count": 0,
                    "retired_count": 0,
                    "allocated_ips": [],
                    "active_allocations": [],
                    "retired_batches": [],
                }
            if new_reg.get("ip_pool_type"):
                new_entry["ip_pool_type"] = new_reg["ip_pool_type"]
            tgt_batches = new_reg.setdefault("retired_batches", [])
            tgt_active = list(new_reg.get("active_allocations", []))
            tgt_active.append(new_entry)
            tgt_active.sort(key=lambda a: C.ip_sort_key(a["ip"]))
            tgt_all = sorted(set(new_reg.get("allocated_ips", [])) | {new_ip}, key=C.ip_sort_key)
            tgt_ret_set = {ip for bx in tgt_batches for ip in (bx.get("ips") or bx.get("retired_ips") or [])}
            tgt_act_set = {a["ip"] for a in tgt_active}
            assert len(tgt_ret_set & tgt_act_set) == 0 and (tgt_ret_set | tgt_act_set == set(tgt_all)), "target registry set invariant violated"
            new_reg.update({
                "updated_at": now_s, "allocated_ips": tgt_all, "allocated_count": len(tgt_all),
                "active_count": len(tgt_active), "retired_count": len(tgt_ret_set), "active_allocations": tgt_active,
            })
            C.atomic_write_json(it["reg_path"], new_reg)

        # Start sirius over SSH on new IP (supporting dual-EIP hosts with explicit listen IP + sirius2 setup-net.sh)
        start_cmd = (
            f"python3 - <<'PYEOF'\n"
            f"import json, os, subprocess\n"
            f"p = '/etc/sirius/config.json'\n"
            f"d = json.load(open(p))\n"
            f"inb = d.get('inbounds', [{{}}])[0]\n"
            f"if inb.get('listen') == {old_ip!r}:\n"
            f"    inb['listen'] = {new_ip!r}\n"
            f"    with open(p, 'w') as f:\n"
            f"        json.dump(d, f, indent=2)\n"
            f"    os.chmod(p, 0o600)\n"
            f"    ck = subprocess.run(['/usr/bin/sirius', 'check', '-D', '/etc/sirius', '-c', p], capture_output=True, text=True)\n"
            f"    if ck.returncode != 0:\n"
            f"        raise RuntimeError(ck.stderr or ck.stdout)\n"
            f"if os.path.exists('/etc/sirius2/setup-net.sh'):\n"
            f"    subprocess.run(['bash', '/etc/sirius2/setup-net.sh'], check=True)\n"
            f"    subprocess.run(['systemctl', 'restart', 'sirius2'], check=True)\n"
            f"PYEOF\n"
            f"systemctl start sirius && sleep 3 && systemctl is-active sirius"
        )
        deadline = time.monotonic() + 180
        started = False
        while time.monotonic() < deadline:
            p = subprocess.run(
                ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                 "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=6", f"root@{new_ip}",
                 start_cmd],
                capture_output=True, text=True, timeout=25,
            )
            if p.returncode == 0 and "active" in p.stdout:
                started = True
                break
            time.sleep(3)
        if not started:
            raise RuntimeError(f"Failed to start sirius on {new_ip}")
        print(f"{tag} READY {old_ip} -> {new_ip}:{it['port']} ({it['style']})", flush=True)
        done.append(it)

    # Wait 12s, fix GeoIP per region in BI, verify RU node_delivery_assignments & EIP audit
    time.sleep(12)
    ips_sql = ",".join(f"'{it['new_ip']}'" for it in done)
    de_ips = [it["new_ip"] for it in done if it["region_code"] == "ger-frankfurt-1"]
    fr_ips = [it["new_ip"] for it in done if it["region_code"] == "fr-marseille-1"]
    geo_sqls = []
    if de_ips:
        de_sql = ",".join(f"'{x}'" for x in de_ips)
        geo_sqls.append(f"""q('''
UPDATE nodes
SET country_code='DE', country_name='Germany', region_name='Hesse', city_name='Frankfurt',
    latitude=50.1109, longitude=8.6821,
    name=CASE WHEN name LIKE 'DE-%' THEN name ELSE CONCAT('DE-vless-', RIGHT(REPLACE(server,'.',''), 6)) END
WHERE server IN ({de_sql}) AND status=10
''')""")
    if fr_ips:
        fr_sql = ",".join(f"'{x}'" for x in fr_ips)
        geo_sqls.append(f"""q('''
UPDATE nodes
SET country_code='FR', country_name='France', region_name='Bouches-du-Rhône', city_name='Marseille',
    latitude=43.2965, longitude=5.3698,
    name=CASE WHEN name LIKE 'FR-%' THEN name ELSE CONCAT('FR-vless-', RIGHT(REPLACE(server,'.',''), 6)) END
WHERE server IN ({fr_sql}) AND status=10
''')""")
    geo_block = "\n".join(geo_sqls)
    bi_body = f"""
{geo_block}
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

    # Audit local registries vs cloud DescribeEips across all managed regions
    local_ips = set()
    main_cnt = sec_cnt = 0
    for _cidr, a in C.load_active_allocations(active_only=False):
        local_ips.add(a["ip"])
        if (a.get("bind_level") or "MAIN").upper() == "SECONDARY":
            sec_cnt += 1
        else:
            main_cnt += 1
    _by_reg, eips = client.list_all_eips_all_regions()
    cloud_ips = {x.get("EipAddress") for x in eips if x.get("EipAddress")}
    unbound = [x for x in eips if not x.get("InstanceUUID")]
    cloud_main = sum(1 for x in eips if (x.get("IpBindLevel") or "").upper() == "MAIN")
    cloud_sec = sum(1 for x in eips if (x.get("IpBindLevel") or "").upper() == "SECONDARY")
    diff = len(local_ips ^ cloud_ips)
    exp_tot = sum(v[0] for v in C.REGION_EXPECTED.values())
    exp_main = sum(v[1] for v in C.REGION_EXPECTED.values())
    exp_sec = sum(v[2] for v in C.REGION_EXPECTED.values())
    print(
        f"FINAL KAOPU EIP AUDIT: total={len(eips)}, bound={len(eips)-len(unbound)}, unbound={len(unbound)}, "
        f"cloud(MAIN={cloud_main}, SEC={cloud_sec}), local(total={len(local_ips)}, MAIN={main_cnt}, SEC={sec_cnt}), diff={diff}",
        flush=True,
    )
    if diff or len(unbound) or len(eips) != exp_tot or cloud_main != exp_main or cloud_sec != exp_sec:
        raise RuntimeError("FINAL EIP AUDIT DEVIATION DETECTED")


if __name__ == "__main__":
    main()
