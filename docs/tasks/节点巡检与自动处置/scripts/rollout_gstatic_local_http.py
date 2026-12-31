#!/usr/bin/env python3
"""Canary & rolling rollout of `www.gstatic.com:80 -> sirius-local-http` across all 201 Kaopu + Zenlayer VMs.

Features:
  - Dynamic 201-VM inventory (121 unique Kaopu MAIN VMs + 80 Zenlayer VMs; skips 2 Kaopu SECONDARY EIPs).
  - Idempotent, resumable state in state/gstatic_local_http_rollout.json.
  - Pre-restart `sirius check`, automatic rollback on restart/E2E failure, and circuit breaker.
  - Automatic ProxyJump fallback via DE Kaopu node if direct SSH to Zenlayer transiently times out.
  - Canary health verification via BI 15m/60m RU connectivity + live sirius.log inspection.

Security: NEVER prints UUID, service_name, secrets, keys, or tokens.
"""
import argparse
import json
import os
import subprocess
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import kaopu_common as C
from scan_cpu_mem_bw import load_kaopu_inventory
from zenlayer_swap_to_b2 import ZEN_ACTIVE_PATH

STATE_PATH = os.path.join(os.path.dirname(SCRIPT_DIR), "state", "gstatic_local_http_rollout.json")
JUMP_FALLBACK = "root@109.64.216.215"
CANARY_IPS = ("45.149.27.56", "130.78.24.130")

TARGET_RULE = {
    "domain": ["www.gstatic.com"],
    "port": [80],
    "network": "tcp",
    "outbound": "sirius-local-http",
}


def ssh_py_resilient(ip, script, timeout=45):
    """Run python script via SSH; if direct connect/banner times out and target != jump, retry via ProxyJump."""
    base_opts = [
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=10",
        "-o", "ServerAliveCountMax=3",
    ]
    attempts = [None]
    if ip != "109.64.216.215":
        attempts.append(JUMP_FALLBACK)
    last_err = None
    for jump in attempts:
        cmd = ["ssh"] + base_opts
        if jump:
            pc = f"ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -W %h:%p {jump}"
            cmd += ["-o", f"ProxyCommand={pc}"]
        cmd += [f"root@{ip}", "python3 -"]
        try:
            p = subprocess.run(cmd, input=script, capture_output=True, text=True, timeout=timeout)
            if p.returncode == 0:
                return p.stdout
            err_s = (p.stderr or p.stdout or "").strip()
            last_err = f"rc={p.returncode} {err_s[:260]}"
            if "Connection timed out" in err_s or "banner exchange" in err_s or p.returncode == 255:
                continue
            raise RuntimeError(f"SSH {ip} failed: {last_err}")
        except subprocess.TimeoutExpired:
            last_err = f"timeout({timeout}s)"
            continue
    raise RuntimeError(f"SSH {ip} failed after fallback: {last_err}")


def load_state():
    if os.path.exists(STATE_PATH):
        with open(STATE_PATH, "r", encoding="utf-8") as f:
            st = json.load(f)
    else:
        st = {"applied": {}, "history": [], "circuit_broken": False, "circuit_reason": ""}
    st.setdefault("applied", {})
    st.setdefault("history", [])
    st.setdefault("circuit_broken", False)
    st.setdefault("circuit_reason", "")
    return st


def save_state(state):
    C.atomic_write_json(STATE_PATH, state)


def list_all_fleet_vms():
    """Return ordered list of dicts for all 201 unique VMs:
    1) Kaopu 2C4G-heavy /24s (45.149.27, 130.78.24, 135.126.49)
    2) Kaopu FRA 4C8G (109.64.216, 79.183.217)
    3) Kaopu MRS 4C8G (109.64.204)
    4) Zenlayer FRA 4C8G (79.183.123, 109.64.155)
    """
    main_vms, _, _ = load_kaopu_inventory()
    tier_order = {
        "45.149.27.0/24": 1,
        "130.78.24.0/24": 2,
        "135.126.49.0/24": 3,
        "109.64.216.0/24": 4,
        "79.183.217.0/24": 5,
        "109.64.204.0/24": 6,
    }
    vms = []
    seen = set()
    for ip, meta in sorted(
        main_vms.items(),
        key=lambda kv: (tier_order.get(kv[1]["subnet"], 9), C.ip_sort_key(kv[0])),
    ):
        seen.add(ip)
        vms.append({"cloud": "kaopu", "ip": ip, "subnet": meta["subnet"], "region": meta["region"]})

    if os.path.exists(ZEN_ACTIVE_PATH):
        zdata = json.load(open(ZEN_ACTIVE_PATH, encoding="utf-8"))
        zitems = zdata.get("nodes") if isinstance(zdata, dict) else zdata
        z_ips = []
        for it in (zitems or []):
            ip = it.get("ip") if isinstance(it, dict) else it
            if ip and ip not in seen:
                seen.add(ip)
                z_ips.append(ip)
        for ip in sorted(z_ips, key=C.ip_sort_key):
            subnet = ".".join(ip.split(".")[:3]) + ".0/24"
            vms.append({"cloud": "zenlayer", "ip": ip, "subnet": subnet, "region": "eu-central-1"})
    return vms


def apply_on_host(ip, dry_run=False):
    script = f"""
import json, os, shutil, stat, subprocess, sys, time

TARGET_RULE = {json.dumps(TARGET_RULE)}
DRY_RUN = {dry_run!r}

def is_gstatic_rule(r):
    return (
        r.get("outbound") == "sirius-local-http"
        and r.get("domain") == ["www.gstatic.com"]
        and r.get("port") == [80]
        and r.get("network") == "tcp"
    )

def apply_one(cfg_path, svc_name):
    bak_path = cfg_path + ".bak-pre-gstatic"
    st = os.stat(cfg_path)
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    outbounds = cfg.get("outbounds") or []
    if not any(o.get("tag") == "sirius-local-http" for o in outbounds):
        return f"ERR:NO_SIRIUS_LOCAL_HTTP_OUTBOUND({{svc_name}})", 2

    route = cfg.setdefault("route", {{}})
    rules = route.setdefault("rules", [])
    if any(is_gstatic_rule(r) for r in rules):
        return f"ALREADY_PRESENT({{svc_name}})", 0

    insert_idx = None
    for i, r in enumerate(rules):
        if r.get("outbound") == "sirius-local-http":
            insert_idx = i + 1
    first_guard = next((i for i, r in enumerate(rules) if r.get("ip_is_private") or "conn_type" in r), len(rules))
    if insert_idx is None or insert_idx > first_guard:
        insert_idx = first_guard

    if DRY_RUN:
        return f"DRY_RUN_WOULD_INSERT_AT={{insert_idx}}({{svc_name}})", 0

    if not os.path.exists(bak_path):
        shutil.copy2(cfg_path, bak_path)
        os.chown(bak_path, st.st_uid, st.st_gid)

    rules.insert(insert_idx, TARGET_RULE)
    tmp_path = cfg_path + ".tmp-gstatic"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
        f.write("\\n")

    chk = subprocess.run(["sirius", "check", "-c", tmp_path], capture_output=True, text=True)
    if chk.returncode != 0:
        os.remove(tmp_path)
        return f"ERR:CHECK_FAILED({{svc_name}}):" + (chk.stderr or chk.stdout).strip()[:250], 3

    os.chown(tmp_path, st.st_uid, st.st_gid)
    os.chmod(tmp_path, stat.S_IMODE(st.st_mode))
    os.replace(tmp_path, cfg_path)

    rst = subprocess.run(["systemctl", "restart", svc_name], capture_output=True, text=True)
    if rst.returncode != 0:
        shutil.copy2(bak_path, cfg_path)
        os.chown(cfg_path, st.st_uid, st.st_gid)
        os.chmod(cfg_path, stat.S_IMODE(st.st_mode))
        subprocess.run(["systemctl", "restart", svc_name], capture_output=True, text=True)
        return f"ERR:RESTART_FAILED_ROLLED_BACK({{svc_name}}):" + (rst.stderr or rst.stdout).strip()[:200], 4

    for _ in range(15):
        act = subprocess.run(["systemctl", "is-active", svc_name], capture_output=True, text=True).stdout.strip()
        if act == "active":
            break
        time.sleep(1)
    else:
        shutil.copy2(bak_path, cfg_path)
        os.chown(cfg_path, st.st_uid, st.st_gid)
        os.chmod(cfg_path, stat.S_IMODE(st.st_mode))
        subprocess.run(["systemctl", "restart", svc_name], capture_output=True, text=True)
        return f"ERR:INACTIVE_AFTER_RESTART_ROLLED_BACK({{svc_name}})", 5

    ports = [ib.get("listen_port") for ib in (cfg.get("inbounds") or []) if ib.get("listen_port")]
    ss_out = subprocess.run(["ss", "-tlnp"], capture_output=True, text=True).stdout
    listening = [p for p in ports if f":{{p}} " in ss_out]
    if not listening:
        time.sleep(2)
        ss_out = subprocess.run(["ss", "-tlnp"], capture_output=True, text=True).stdout
        listening = [p for p in ports if f":{{p}} " in ss_out]
    return f"APPLIED_OK({{svc_name}},idx={{insert_idx}},ports={{listening}})", 0

targets = [("/etc/sirius/config.json", "sirius")]
if os.path.exists("/etc/sirius2/config.json"):
    if subprocess.run(["systemctl", "is-active", "sirius2"], capture_output=True, text=True).stdout.strip() == "active":
        targets.append(("/etc/sirius2/config.json", "sirius2"))

results = []
for cfg_p, svc in targets:
    msg, rc = apply_one(cfg_p, svc)
    results.append(msg)
    if rc != 0:
        print(" ".join(results))
        sys.exit(rc)

if DRY_RUN:
    print("STATUS:" + " | ".join(results))
elif all(r.startswith("ALREADY_PRESENT") for r in results):
    print("STATUS:ALREADY_PRESENT " + " | ".join(results))
else:
    print("STATUS:APPLIED_OK " + " | ".join(results))
"""
    return ssh_py_resilient(ip, script, timeout=60).strip()


def rollback_on_host(ip):
    script = """
import json, os, stat, subprocess, sys, time

def rollback_one(cfg_path, svc_name):
    st = os.stat(cfg_path)
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    rules = (cfg.get("route") or {}).get("rules") or []
    new_rules = [
        r for r in rules
        if not (
            r.get("outbound") == "sirius-local-http"
            and r.get("domain") == ["www.gstatic.com"]
            and r.get("port") == [80]
            and r.get("network") == "tcp"
        )
    ]
    if len(new_rules) == len(rules):
        return f"NOT_PRESENT({svc_name})", 0

    cfg["route"]["rules"] = new_rules
    tmp_path = cfg_path + ".tmp-rollback"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
        f.write("\\n")

    chk = subprocess.run(["sirius", "check", "-c", tmp_path], capture_output=True, text=True)
    if chk.returncode != 0:
        os.remove(tmp_path)
        return f"ERR:CHECK_FAILED({svc_name}):" + (chk.stderr or chk.stdout).strip()[:250], 3

    os.chown(tmp_path, st.st_uid, st.st_gid)
    os.chmod(tmp_path, stat.S_IMODE(st.st_mode))
    os.replace(tmp_path, cfg_path)
    subprocess.run(["systemctl", "restart", svc_name], check=True)
    for _ in range(15):
        if subprocess.run(["systemctl", "is-active", svc_name], capture_output=True, text=True).stdout.strip() == "active":
            break
        time.sleep(1)
    return f"ROLLED_BACK_OK({svc_name})", 0

targets = [("/etc/sirius/config.json", "sirius")]
if os.path.exists("/etc/sirius2/config.json"):
    if subprocess.run(["systemctl", "is-active", "sirius2"], capture_output=True, text=True).stdout.strip() == "active":
        targets.append(("/etc/sirius2/config.json", "sirius2"))

results = []
for cfg_p, svc in targets:
    msg, rc = rollback_one(cfg_p, svc)
    results.append(msg)
    if rc != 0:
        print(" ".join(results))
        sys.exit(rc)
print("STATUS:ROLLED_BACK_OK " + " | ".join(results))
"""
    return ssh_py_resilient(ip, script, timeout=60).strip()


def verify_e2e_on_host(ip):
    """Run local E2E proxy verification against each active sirius/sirius2 plain-gRPC inbound without exposing secrets.
    Returns (ok: bool, summary: str). For non-plain-gRPC control nodes (Vision/WS), skips proxy test cleanly."""
    script = """
import json, os, subprocess, sys, tempfile, time

def verify_one(cfg_path, svc_name, local_port):
    cfg = json.load(open(cfg_path))
    vless_ib = next(
        (
            ib for ib in (cfg.get("inbounds") or [])
            if ib.get("type") == "vless"
            and (ib.get("transport") or {}).get("type") == "grpc"
            and not (ib.get("tls") or {}).get("enabled")
        ),
        None,
    )
    if not vless_ib:
        return True, f"{svc_name}:SKIP_NON_PLAIN_GRPC"

    listen_addr = (vless_ib.get("listen") or "").strip()
    target_server = "127.0.0.1" if listen_addr in ("", "::", "0.0.0.0") else listen_addr
    user = (vless_ib.get("users") or [{}])[0]
    client_cfg = {
        "log": {"level": "error"},
        "inbounds": [
            {"type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": local_port}
        ],
        "outbounds": [
            {
                "type": "vless",
                "tag": "proxy",
                "server": target_server,
                "server_port": vless_ib["listen_port"],
                "uuid": user["uuid"],
                "transport": {
                    "type": "grpc",
                    "service_name": vless_ib["transport"]["service_name"],
                },
            }
        ],
        "route": {"final": "proxy"},
    }

    fd, path = tempfile.mkstemp(prefix="gstatic_verify_", suffix=".json")
    os.close(fd)
    with open(path, "w") as f:
        json.dump(client_cfg, f)

    proc = subprocess.Popen(["sirius", "run", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(1.5)
        if proc.poll() is not None:
            return False, f"{svc_name}:CLIENT_EXITED:" + (proc.stderr.read() or "")[:150]

        proxy_url = f"http://127.0.0.1:{local_port}"
        cases = [
            ("gstatic_http_204", ["curl", "-sS", "-m", "8", "-x", proxy_url, "-D", "-", "-o", "/dev/null", "http://www.gstatic.com/generate_204"]),
            ("gstatic_https_443", ["curl", "-sS", "-m", "10", "-x", proxy_url, "-D", "-", "-o", "/dev/null", "https://www.gstatic.com/generate_204"]),
            ("cf_http_204", ["curl", "-sS", "-m", "8", "-x", proxy_url, "-D", "-", "-o", "/dev/null", "http://cp.cloudflare.com/generate_204"]),
        ]
        all_ok = True
        parts = []
        for name, cmd in cases:
            p = subprocess.run(cmd, capture_output=True, text=True)
            lines = [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]
            status_line = next((ln for ln in reversed(lines) if ln.startswith("HTTP/")), "NO_HTTP")
            probe_hdr = any(ln.lower().startswith("x-sirius-probe:") for ln in lines)
            code_ok = (" 204" in status_line or " 200" in status_line)
            if name in ("gstatic_http_204", "cf_http_204") and not (code_ok and probe_hdr):
                all_ok = False
            if name == "gstatic_https_443" and not (code_ok and not probe_hdr):
                all_ok = False
            parts.append(f"{name}={status_line}(probe={int(probe_hdr)})")
        return all_ok, f"{svc_name}({target_server}):" + " | ".join(parts)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        if os.path.exists(path):
            os.remove(path)

targets = [("/etc/sirius/config.json", "sirius", 19876)]
if os.path.exists("/etc/sirius2/config.json"):
    if subprocess.run(["systemctl", "is-active", "sirius2"], capture_output=True, text=True).stdout.strip() == "active":
        targets.append(("/etc/sirius2/config.json", "sirius2", 19877))

overall_ok = True
all_skipped = True
outs = []
for cfg_p, svc, lp in targets:
    ok, msg = verify_one(cfg_p, svc, lp)
    outs.append(msg)
    if not ok:
        overall_ok = False
    if "SKIP_NON_PLAIN_GRPC" not in msg:
        all_skipped = False

if all_skipped:
    print("E2E_SKIP:" + " ; ".join(outs))
elif overall_ok:
    print("E2E_OK:" + " ; ".join(outs))
else:
    print("E2E_FAIL:" + " ; ".join(outs))
"""
    out = ssh_py_resilient(ip, script, timeout=75).strip()
    ok = out.startswith("E2E_OK:") or out.startswith("E2E_SKIP:")
    return ok, out


def check_canaries(ips):
    """Check BI 15m/60m RU connectivity + live sirius.log gstatic:80 count on canary nodes."""
    import report_abc_11 as R

    data = R.query_bi(list(ips))
    nodes = data["nodes"]
    id_to_ip = {v["id"]: ip for ip, v in nodes.items()}
    s15 = R.agg_stats(data["s15"], id_to_ip)
    s60 = R.agg_stats(data["s60"], id_to_ip)
    all_pass = True
    print(f"=== CANARY CHECK @ {C.cst_now()} ===")
    for ip in ips:
        nd = nodes.get(ip)
        b15 = s15[ip]
        b60 = s60[ip]
        n15, ok15 = b15["all_n"], b15["all_ok"]
        n60, ok60 = b60["all_n"], b60["all_ok"]
        r15 = (ok15 / n15 * 100.0) if n15 else -1.0
        r60 = (ok60 / n60 * 100.0) if n60 else -1.0
        ios15 = (b15["ios_ok"] / b15["ios_n"] * 100.0) if b15["ios_n"] else -1.0
        conns = nd["conns"] if nd else 0
        bi_s = (
            f"conns={conns} 15m={r15:.1f}%(N={n15},iOS={ios15:.1f}%) "
            f"60m={r60:.1f}%(N={n60})"
            if nd
            else "BI=NO_DATA"
        )
        if not nd or (n15 >= 20 and r15 < 80.0 and ios15 < 85.0):
            all_pass = False
        log_script = """
import subprocess
act = subprocess.run(["systemctl", "is-active", "sirius"], capture_output=True, text=True).stdout.strip()
lines = open("/var/log/sirius/sirius.log", errors="ignore").readlines()[-50000:]
g80 = sum(1 for l in lines if "www.gstatic.com:80" in l and "sirius-local-http" in l)
g443 = sum(1 for l in lines if "www.gstatic.com:443" in l)
errs = sum(1 for l in lines if "localhttp" in l.lower() and "error" in l.lower())
print(f"active={act} gstatic80_local={g80} gstatic443={g443} lh_err={errs}")
"""
        lout = ssh_py_resilient(ip, log_script, timeout=25).strip()
        if "active=active" not in lout:
            all_pass = False
        print(f"  {ip}: {bi_s} | {lout}")
    print(f"CANARY_VERDICT: {'PASS' if all_pass else 'WARN'}")
    return all_pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--status", action="store_true", help="Print rollout progress summary")
    ap.add_argument("--check-canaries", action="store_true", help="Verify canary BI & log health")
    ap.add_argument("--ips", help="Comma-separated explicit target IPs")
    ap.add_argument("--step", type=int, default=0, help="Apply to next N un-applied VMs from fleet")
    ap.add_argument("--verify-e2e", action="store_true", help="Run E2E proxy verification after apply")
    ap.add_argument("--rollback", action="store_true", help="Remove www.gstatic.com:80 rule and restart")
    ap.add_argument("--reset-circuit", action="store_true", help="Clear circuit_broken flag")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--interval-sec", type=int, default=0, help="Sleep seconds between hosts")
    args = ap.parse_args()

    state = load_state()
    if args.reset_circuit:
        state["circuit_broken"] = False
        state["circuit_reason"] = ""
        save_state(state)
        print("CIRCUIT_RESET: OK")
        return

    vms = list_all_fleet_vms()
    fleet_ips = [v["ip"] for v in vms]
    applied_in_fleet = [ip for ip in fleet_ips if ip in state["applied"]]
    remaining = [v for v in vms if v["ip"] not in state["applied"]]

    if args.status:
        print(
            f"GSTATIC_ROLLOUT_STATUS: applied={len(applied_in_fleet)}/{len(vms)} "
            f"remaining={len(remaining)} circuit_broken={state['circuit_broken']} "
            f"reason={state['circuit_reason'] or '-'}"
        )
        return

    if args.check_canaries:
        ok = check_canaries(CANARY_IPS)
        sys.exit(0 if ok else 1)

    if state["circuit_broken"] and not args.rollback:
        print(f"ABORT:CIRCUIT_BROKEN reason={state['circuit_reason']}")
        sys.exit(2)

    if args.ips:
        targets = [x.strip() for x in args.ips.split(",") if x.strip()]
    elif args.step > 0:
        targets = [v["ip"] for v in remaining[: args.step]]
        if not targets:
            print(f"ROLLOUT_COMPLETE: {len(applied_in_fleet)}/{len(vms)} (remaining=0)")
            return
    else:
        ap.error("Specify --status, --check-canaries, --ips, or --step N")

    done_this_run = 0
    ssh_skipped = []
    for idx, ip in enumerate(targets):
        now = C.cst_now()
        if args.rollback:
            res = rollback_on_host(ip)
            print(f"[{now}] ROLLBACK {ip}: {res}")
            state["applied"].pop(ip, None)
            state["history"].append({"ts": now, "ip": ip, "action": "rollback", "res": res})
            save_state(state)
            done_this_run += 1
        else:
            try:
                res = apply_on_host(ip, dry_run=args.dry_run)
            except RuntimeError as e:
                print(f"[{now}] SKIP_SSH {ip}: {e}")
                ssh_skipped.append(ip)
                continue
            print(f"[{now}] APPLY {ip}: {res}")
            if args.dry_run:
                continue
            if "APPLIED_OK" in res or "ALREADY_PRESENT" in res:
                if args.verify_e2e:
                    ok, vres = verify_e2e_on_host(ip)
                    print(f"[{now}] E2E {ip}: {vres}")
                    if not ok:
                        rb = rollback_on_host(ip)
                        state["circuit_broken"] = True
                        state["circuit_reason"] = f"E2E_FAIL on {ip}: {vres} (rollback={rb})"
                        state["history"].append({"ts": now, "ip": ip, "action": "e2e_fail_rollback", "res": state["circuit_reason"]})
                        save_state(state)
                        print(f"[{now}] CIRCUIT_BROKEN {ip}: rolled back ({rb}) and stopping!")
                        sys.exit(3)
                else:
                    vres = "e2e_not_requested"
                state["applied"][ip] = {"ts": now, "res": res, "e2e": vres}
                state["history"].append({"ts": now, "ip": ip, "action": "apply", "res": res})
                save_state(state)
                done_this_run += 1
            else:
                state["circuit_broken"] = True
                state["circuit_reason"] = f"APPLY_ERR on {ip}: {res}"
                state["history"].append({"ts": now, "ip": ip, "action": "apply_err", "res": res})
                save_state(state)
                print(f"[{now}] CIRCUIT_BROKEN {ip}: {res}")
                sys.exit(4)

        if args.interval_sec > 0 and idx + 1 < len(targets):
            time.sleep(args.interval_sec)

    applied_now = sum(1 for ip in fleet_ips if ip in state["applied"])
    rem_now = len(vms) - applied_now
    print(
        f"STEP_SUMMARY: done={done_this_run} ssh_skipped={len(ssh_skipped)} "
        f"progress={applied_now}/{len(vms)} remaining={rem_now}"
    )


if __name__ == "__main__":
    main()
