#!/usr/bin/env python3
"""Monitor pending-validation IPv4 subnets from ip段台账与使用状态.md via RIPEstat RPKI API.

Behavior:
  - Reads Section 一 of ip段台账与使用状态.md and selects all rows whose status contains '待校验'.
  - Queries RIPEstat RPKI validation API (`https://stat.ripe.net/data/rpki-validation/data.json`)
    for each (ASN, CIDR).
  - Persists latest validation status & notification state in `state/rpki_validation_state.json`.
  - When `--notify` is set and a pending subnet validates as `valid` (not yet notified for that
    CIDR+ASN pair), immediately sends an interactive Feishu notification card via `notify_feishu.py`.
"""
import argparse
import datetime as dt
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TASK_DIR = os.path.dirname(SCRIPT_DIR)
STATE_DIR = os.path.join(TASK_DIR, "state")
DEFAULT_LEDGER = os.path.join(TASK_DIR, "ip段台账与使用状态.md")
STATE_PATH = os.path.join(STATE_DIR, "rpki_validation_state.json")
NOTIFY_SCRIPT = os.path.join(SCRIPT_DIR, "notify_feishu.py")
CST = dt.timezone(dt.timedelta(hours=8))

sys.path.insert(0, SCRIPT_DIR)
from check_ip_subnet_expiry import parse_ledger  # noqa: E402


def load_state():
    if not os.path.exists(STATE_PATH):
        return {}
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_state(state):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STATE_PATH)


def query_rpki(asn: str, cidr: str, timeout: int = 15):
    asn_num = str(asn).upper().lstrip("AS").strip()
    url = (
        "https://stat.ripe.net/data/rpki-validation/data.json?"
        + urllib.parse.urlencode({"resource": asn_num, "prefix": cidr})
    )
    req = urllib.request.Request(url, headers={"User-Agent": "v-sdk-test-rpki-monitor/1.0"})
    last_err = None
    for _ in range(2):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            data = payload.get("data") or {}
            return {
                "status": str(data.get("status") or "error").lower(),
                "roas": data.get("validating_roas") or [],
                "error": None,
            }
        except Exception as e:
            last_err = str(e)
    return {"status": "error", "roas": [], "error": last_err}


def send_valid_feishu(passed_items, now_cst: dt.datetime, dry_run: bool = False):
    cidrs_str = "、".join(item["row"]["cidr"] for item in passed_items)
    title = f"🟢 RPKI 校验已通过（{len(passed_items)} 个 /24 可接入备用）"
    subtitle = f"{now_cst.strftime('%Y-%m-%d %H:%M CST')} · RIPE RPKI Validator 实测 valid"

    lines = [
        "**RPKI 校验通过网段清单**",
        "| IP段 | ASN | 云商 / 区域 | 到期日 | RPKI 状态 | 校验 ROA |",
        "|---|---:|---|---|---|---|",
    ]
    for item in passed_items:
        r = item["row"]
        roas = item["res"]["roas"]
        roa_txt = ", ".join(
            f"AS{x.get('origin')} {x.get('prefix')}(/{x.get('max_length')})" for x in roas[:2]
        ) or "valid"
        rpki_url = f"https://rpki-validator.ripe.net/ui/?prefix={urllib.parse.quote(r['cidr'], safe='')}&asns={r['asn']}"
        lines.append(
            f"| **{r['cidr']}** | `AS{r['asn']}` | {r['cloud']}/{r['region']} | {r['expiry_date'].isoformat()} "
            f"| 🟢 `valid` | [{roa_txt}]({rpki_url}) |"
        )
    lines.append("")
    lines.append("**🛠️ 下一步建议**：以上网段 RPKI 已生效，可前往对应云平台（如 Zenlayer）提交 BYOIP 接入备用；接入后同步将 `ip段台账与使用状态.md` 状态更新为 `未使用`。")
    body = "\n".join(lines)

    dedupe_sig = "-".join(sorted(f"{i['row']['cidr'].replace('/', '_')}_AS{i['row']['asn']}" for i in passed_items))
    cmd = [
        sys.executable,
        NOTIFY_SCRIPT,
        "--level",
        "RESOLVED",
        "--header-tag",
        "RPKI 校验通过",
        "--no-level-prefix",
        "--dedupe-key",
        f"rpki-valid-{dedupe_sig}",
        "--cooldown-sec",
        "86400",
        "--title",
        title,
        "--subtitle",
        subtitle,
        "--kv",
        f"已通过网段=<font color='green'>**{len(passed_items)} 个 /24**</font>;;{cidrs_str}",
        "--kv",
        "后续动作=**加入 Zenlayer 平台备用**;;接入后更新台账状态为 未使用",
        "--footer",
        "RPKI 自动巡检（每 10 分钟）· 数据源 RIPEstat RPKI Validation",
        "--body",
        body,
    ]
    if dry_run:
        cmd.append("--dry-run")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.stdout:
        print(proc.stdout.strip())
    if proc.stderr:
        print(proc.stderr.strip(), file=sys.stderr)
    return proc.returncode == 0


def main():
    ap = argparse.ArgumentParser(description="Check RIPE RPKI validation status for pending IPv4 subnets.")
    ap.add_argument("--ledger", default=DEFAULT_LEDGER, help="Path to ip段台账与使用状态.md")
    ap.add_argument("--notify", action="store_true", help="Send Feishu card when any pending subnet becomes valid")
    ap.add_argument("--dry-run", action="store_true", help="Pass --dry-run to notify_feishu.py")
    args = ap.parse_args()

    now_cst = dt.datetime.now(CST)
    rows = parse_ledger(args.ledger)
    pending = [r for r in rows if "待校验" in r["status"]]

    print(f"=== RPKI_PENDING_CHECK ({now_cst.strftime('%Y-%m-%d %H:%M CST')}) ===")
    if not pending:
        print("PENDING: 0 subnets (no rows marked '待校验' in ledger)")
        return 0

    state = load_state()
    newly_valid = []

    for r in pending:
        key = f"{r['cidr']}|AS{r['asn']}"
        res = query_rpki(r["asn"], r["cidr"])
        prev = state.get(key, {})
        st = res["status"]
        roa_summary = ", ".join(
            f"AS{x.get('origin')}:{x.get('prefix')}/{x.get('max_length')}({x.get('validity')})"
            for x in res["roas"][:3]
        ) or ("ERR:" + str(res["error"]) if res["error"] else "none")
        notified = bool(prev.get("notified_valid"))
        icon = "🟢" if st == "valid" else ("🟡" if st in ("unknown", "invalid_asn", "invalid_length") else "⚠️")
        print(
            f"  {icon} {r['cidr']:16s} AS{r['asn']:<7s} {r['cloud']}/{r['region']} "
            f"status={st:<12s} roas=[{roa_summary}] notified={notified}"
        )

        if st == "valid" and not notified:
            newly_valid.append({"key": key, "row": r, "res": res})

        state[key] = {
            "cidr": r["cidr"],
            "asn": r["asn"],
            "cloud": r["cloud"],
            "region": r["region"],
            "status": st,
            "roas": res["roas"],
            "checked_at": now_cst.strftime("%Y-%m-%d %H:%M:%S CST"),
            "notified_valid": notified,
        }

    if newly_valid and args.notify:
        ok = send_valid_feishu(newly_valid, now_cst, dry_run=args.dry_run)
        if ok and not args.dry_run:
            for item in newly_valid:
                state[item["key"]]["notified_valid"] = True
                state[item["key"]]["notified_at"] = now_cst.strftime("%Y-%m-%d %H:%M:%S CST")

    save_state(state)
    return 0


if __name__ == "__main__":
    sys.exit(main())
