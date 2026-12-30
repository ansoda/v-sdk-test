#!/usr/bin/env python3
"""Check IPv4 subnet lease expiry dates from ip段台账与使用状态.md and send Feishu reminders <=2 days ahead.

Source of truth:
  <task_dir>/ip段台账与使用状态.md (Section 一 Markdown table)

Behavior:
  - Parses every IPv4 CIDR row and its expiry date (`DD-MM-YYYY` or `YYYY-MM-DD`).
  - Evaluates remaining days in Asia/Shanghai (UTC+8).
  - When any subnet has `days_left <= --warn-days` (default 2):
      * Prints warning details to stdout.
      * With `--notify`, sends an interactive Feishu card via `notify_feishu.py`
        asking whether to renew / migrate / purchase replacement subnets.
      * Uses a per-day + expiring-set dedupe key (`ip-subnet-expiry-<YYYYMMDD>-<hash6>`)
        so each day from D-2 through D-0 sends at most one reminder without spamming every 10 minutes.
      * By default waits until `--notify-after-hour` (09:00 CST) to avoid midnight pings.
"""
import argparse
import datetime as dt
import hashlib
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TASK_DIR = os.path.dirname(SCRIPT_DIR)
DEFAULT_LEDGER = os.path.join(TASK_DIR, "ip段台账与使用状态.md")
NOTIFY_SCRIPT = os.path.join(SCRIPT_DIR, "notify_feishu.py")
CST = dt.timezone(dt.timedelta(hours=8))

CIDR_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$")


def clean_cell(val: str) -> str:
    s = val.strip()
    # Strip outer markdown bold/backticks repeatedly
    while len(s) >= 2 and (
        (s.startswith("**") and s.endswith("**"))
        or (s.startswith("`") and s.endswith("`"))
    ):
        if s.startswith("**") and s.endswith("**"):
            s = s[2:-2].strip()
        elif s.startswith("`") and s.endswith("`"):
            s = s[1:-1].strip()
    return s


def parse_expiry_date(raw: str) -> dt.date:
    s = clean_cell(raw)
    for fmt in ("%d-%m-%Y", "%Y-%m-%d", "%Y/%m/%d", "%d/%m/%Y"):
        try:
            return dt.datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    raise ValueError(f"Unrecognized expiry date format: {raw!r}")


def parse_ledger(path: str):
    if not os.path.exists(path):
        raise FileNotFoundError(f"Ledger file not found: {path}")

    rows = []
    in_active_section = False
    with open(path, "r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            stripped = line.strip()
            if stripped.startswith("## 一、"):
                in_active_section = True
                continue
            if in_active_section and stripped.startswith("## "):
                break
            if not in_active_section:
                continue
            if not stripped.startswith("|") or not stripped.endswith("|"):
                continue
            parts = [c.strip() for c in stripped[1:-1].split("|")]
            if len(parts) < 9:
                continue
            cidr = clean_cell(parts[0])
            if not CIDR_RE.match(cidr):
                continue
            expiry = parse_expiry_date(parts[2])
            rows.append(
                {
                    "line": line_no,
                    "cidr": cidr,
                    "platform": clean_cell(parts[1]),
                    "expiry_raw": clean_cell(parts[2]),
                    "expiry_date": expiry,
                    "asn": clean_cell(parts[3]),
                    "cloud": clean_cell(parts[4]),
                    "region": clean_cell(parts[5]),
                    "status": clean_cell(parts[6]),
                    "monthly_usd": clean_cell(parts[7]),
                    "renewal_policy": clean_cell(parts[8]),
                    "notes": clean_cell(parts[9]) if len(parts) > 9 else "",
                }
            )
    return rows


def format_days_left(days: int) -> str:
    if days < 0:
        return f"已过期 {-days} 天"
    if days == 0:
        return "今日到期"
    return f"剩 {days} 天"


def build_feishu_args(due_rows, today_cst: dt.date, now_cst: dt.datetime, warn_days: int, dry_run: bool):
    min_days = min(r["days_left"] for r in due_rows)
    level = "P0" if min_days <= 0 else "P1"

    active_due = [r for r in due_rows if "使用中" in r["status"]]
    idle_due = [r for r in due_rows if "使用中" not in r["status"]]
    total_usd = 0.0
    for r in due_rows:
        try:
            total_usd += float(r["monthly_usd"].replace("$", "").replace(",", ""))
        except ValueError:
            pass

    cidrs_sig = ",".join(sorted(r["cidr"] for r in due_rows))
    sig_hash = hashlib.sha1(cidrs_sig.encode("utf-8")).hexdigest()[:6]
    dedupe_key = f"ip-subnet-expiry-{today_cst.strftime('%Y%m%d')}-{sig_hash}"

    title = (
        f"🔴 IP 段今日到期/已过期（{len(due_rows)} 个 /24）"
        if min_days <= 0
        else f"🟠 IP 段临期续订提醒（{len(due_rows)} 个 /24 将在 {warn_days} 天内到期）"
    )
    subtitle = f"{now_cst.strftime('%Y-%m-%d %H:%M CST')} · 使用中 {len(active_due)} 段 · 未使用 {len(idle_due)} 段"

    lines = [
        "**临期 IPv4 网段清单**",
        "| IP段 | 剩余 | 到期日 | 平台 / 云商 | 状态 | 月租 | 策略 |",
        "|---|---:|---|---|---:|---:|---|",
    ]
    for r in due_rows:
        icon = "🔴" if r["days_left"] <= 0 else "🟠"
        lines.append(
            f"| **{r['cidr']}** | {icon} {format_days_left(r['days_left'])} | {r['expiry_date'].isoformat()} "
            f"| {r['platform']} · {r['cloud']}/{r['region']} | {r['status']} | ${r['monthly_usd']} | {r['renewal_policy']} |"
        )

    lines.append("")
    lines.append("---")
    lines.append("**📌 使用明细与备注**")
    for r in due_rows:
        note = r["notes"] or "无"
        lines.append(f"- **{r['cidr']}**（{r['cloud']}/{r['region']}，{r['status']}）：{note}")
    lines.append("")
    lines.append("**🛠️ 请确认操作**：是否需要**续订保留**、**迁出退租**或**新购替代网段**？决策后请更新 `ip段台账与使用状态.md`。")
    body = "\n".join(lines)

    cmd = [
        sys.executable,
        NOTIFY_SCRIPT,
        "--level",
        level,
        "--header-tag",
        "临期续订提醒",
        "--no-level-prefix",
        "--dedupe-key",
        dedupe_key,
        "--cooldown-sec",
        "86400",
        "--title",
        title,
        "--subtitle",
        subtitle,
        "--kv",
        f"临期网段数=<font color='{'red' if min_days <= 0 else 'orange'}'>**{len(due_rows)} 个 /24**</font>;;使用中 {len(active_due)} 段 · 未使用 {len(idle_due)} 段",
        "--kv",
        f"最近到期=**{due_rows[0]['cidr']}**;;{due_rows[0]['expiry_date'].isoformat()}（{format_days_left(due_rows[0]['days_left'])}）",
        "--kv",
        f"涉及月租=**${total_usd:.2f} / 月**;;含自动续费 {sum(1 for r in due_rows if '自动' in r['renewal_policy'])} 段",
        "--kv",
        "待确认动作=**续订 / 迁移 / 新购**;;请回复确认以便提前安排",
        "--footer",
        "IP 段台账自动巡检 · 提前 2 天起每日 09:00 CST 提醒一次直至更新台账",
        "--body",
        body,
    ]
    if dry_run:
        cmd.append("--dry-run")
    return cmd


def main():
    ap = argparse.ArgumentParser(description="Check IPv4 subnet expiry dates and alert via Feishu <=2 days ahead.")
    ap.add_argument("--ledger", default=DEFAULT_LEDGER, help="Path to ip段台账与使用状态.md")
    ap.add_argument("--warn-days", type=int, default=2, help="Notify when days_left <= warn-days (default: 2)")
    ap.add_argument("--upcoming-days", type=int, default=7, help="Show upcoming preview in stdout when days_left <= this")
    ap.add_argument("--notify", action="store_true", help="Send Feishu card when any subnet is within --warn-days")
    ap.add_argument("--notify-after-hour", type=int, default=9, help="Defer Feishu push before this CST hour (default: 9)")
    ap.add_argument("--force-anytime", action="store_true", help="Ignore --notify-after-hour window")
    ap.add_argument("--today", default="", help="Override CST date (YYYY-MM-DD) for testing")
    ap.add_argument("--dry-run", action="store_true", help="Pass --dry-run to notify_feishu.py (do not POST)")
    args = ap.parse_args()

    now_cst = dt.datetime.now(CST)
    if args.today:
        today_cst = dt.datetime.strptime(args.today, "%Y-%m-%d").date()
        now_cst = dt.datetime(today_cst.year, today_cst.month, today_cst.day, 10, 0, tzinfo=CST)
    else:
        today_cst = now_cst.date()

    rows = parse_ledger(args.ledger)
    for r in rows:
        r["days_left"] = (r["expiry_date"] - today_cst).days
    rows.sort(key=lambda r: (r["days_left"], r["cidr"]))

    due_rows = [r for r in rows if r["days_left"] <= args.warn_days]
    upcoming_rows = [r for r in rows if args.warn_days < r["days_left"] <= args.upcoming_days]

    print(f"=== IP_SUBNET_EXPIRY (today={today_cst.isoformat()} CST, warn<={args.warn_days}d) ===")
    if rows:
        nxt = rows[0]
        print(
            f"TRACKED: {len(rows)} subnets | DUE_SOON(<={args.warn_days}d): {len(due_rows)} | "
            f"NEXT_DUE: {nxt['cidr']} ({nxt['expiry_date'].isoformat()}, {nxt['days_left']}d, "
            f"{nxt['cloud']}/{nxt['region']}, {nxt['status']}, {nxt['renewal_policy']})"
        )
    else:
        print("TRACKED: 0 subnets (WARN: no valid CIDR rows parsed)")
        return 1

    if upcoming_rows:
        print(f"--- UPCOMING ({args.warn_days + 1}..{args.upcoming_days}d): {len(upcoming_rows)} ---")
        for r in upcoming_rows:
            print(
                f"  {r['cidr']:16s} due={r['expiry_date'].isoformat()} ({r['days_left']:2d}d) "
                f"{r['platform']:6s} {r['cloud']}/{r['region']} [{r['status']}] ${r['monthly_usd']} ({r['renewal_policy']})"
            )

    if not due_rows:
        print("STATUS: OK (no subnet expiring within alert window)")
        return 0

    print(f"--- ALERT DUE_SOON (<={args.warn_days}d): {len(due_rows)} ---")
    for r in due_rows:
        print(
            f"  [DUE] {r['cidr']:16s} due={r['expiry_date'].isoformat()} ({format_days_left(r['days_left'])}) "
            f"{r['platform']:6s} {r['cloud']}/{r['region']} [{r['status']}] ${r['monthly_usd']} ({r['renewal_policy']})"
        )

    if args.notify:
        if not args.dry_run and not args.force_anytime and now_cst.hour < args.notify_after_hour:
            print(f"NOTIFY: DEFERRED (current {now_cst.strftime('%H:%M')} CST < {args.notify_after_hour:02d}:00 CST)")
            return 0
        cmd = build_feishu_args(due_rows, today_cst, now_cst, args.warn_days, args.dry_run)
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.stdout:
            print(proc.stdout.strip())
        if proc.stderr:
            print(proc.stderr.strip(), file=sys.stderr)
        return proc.returncode

    return 0


if __name__ == "__main__":
    sys.exit(main())
