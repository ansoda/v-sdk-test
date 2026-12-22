#!/usr/bin/env python3
"""Prepare one or more single-IP Kaopu VMs (4C8G or 2C4G) for swap_eip_keep_config.py --skip-pre
by converting their config to B2 (vless_grpc:2083) with a fresh random service_name, verifying
with `sirius check`, stopping sirius, and atomically updating state/allocated_*.json metadata.
"""
import json
import os
import subprocess
import sys
import uuid

import kaopu_common as C


def ssh_py(ip, script):
    p = subprocess.run(
        [
            "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
            "-o", "ConnectTimeout=10", f"root@{ip}", "python3", "-",
        ],
        input=script, text=True, capture_output=True, timeout=30,
    )
    if p.returncode != 0:
        raise RuntimeError(f"SSH {ip} failed: {p.stdout} {p.stderr}")
    return p.stdout.strip()


def main():
    ips = sys.argv[1:]
    if not ips:
        raise SystemExit("Usage: prep_upgrade_to_b2.py <ip1> [ip2 ...]")
    by_reg = {}
    for ip in ips:
        a, b, c, _ = ip.split(".")
        reg_path = os.path.join(C.STATE_DIR, f"allocated_{a}_{b}_{c}.json")
        if not os.path.exists(reg_path):
            raise RuntimeError(f"Registry file not found: {reg_path}")
        svc = "service-" + uuid.uuid4().hex[:10]
        ssh_py(ip, f"""
import json, os, subprocess
SVC = {svc!r}
cfg = json.load(open("/etc/sirius/config.json"))
inb = cfg["inbounds"][0]
inb["tag"] = "vless-in"
inb["listen_port"] = 2083
inb.pop("custom_info_required", None)
inb.pop("tls", None)
for u in inb.get("users", []):
    u.pop("flow", None)
inb["transport"] = {{"type": "grpc", "service_name": SVC}}
with open("/etc/sirius/config.json", "w") as f:
    json.dump(cfg, f, indent=2)
os.chmod("/etc/sirius/config.json", 0o600)

for p in ("/etc/sirius/config.outbounds.tmpl.json", "/etc/sirius/config.outbounds.json"):
    d = json.load(open(p))
    outb = d["outbounds"][0]
    outb["tag"] = "vless-in"
    outb["server_port"] = 2083
    outb.pop("flow", None)
    outb.pop("custom_info_required", None)
    outb.pop("tls", None)
    outb["transport"] = {{"type": "grpc", "service_name": SVC}}
    with open(p, "w") as f:
        json.dump(d, f, indent=2)
    os.chmod(p, 0o600)

ck = subprocess.run(["/usr/bin/sirius", "check", "-D", "/etc/sirius", "-c", "/etc/sirius/config.json"], capture_output=True, text=True)
assert ck.returncode == 0, ck.stderr or ck.stdout
subprocess.run(["systemctl", "stop", "sirius"], check=True)
print("B2_PREP_OK")
""")
        print(f"PREP_OK {ip} -> B2 (vless_grpc:2083, fresh service_name applied & sirius stopped)", flush=True)
        by_reg.setdefault(reg_path, []).append((ip, f"{a}-B2-gRPC-2083"))

    for reg_path, entries in by_reg.items():
        with open(reg_path, "r", encoding="utf-8") as f:
            reg = json.load(f)
        mp = dict(entries)
        for item in reg["active_allocations"]:
            if item["ip"] in mp:
                item["sni"] = "-"
                item["style"] = mp[item["ip"]]
                item["port"] = 2083
                item["fp"] = "-"
        C.atomic_write_json(reg_path, reg)
        print(f"REGISTRY_UPDATED_OK {os.path.basename(reg_path)}", flush=True)


if __name__ == "__main__":
    main()
