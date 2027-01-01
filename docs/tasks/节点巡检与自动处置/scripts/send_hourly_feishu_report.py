#!/usr/bin/env python3
"""Parse the latest patrol round output (+ EIP audit + IP subnet expiry) and send a clean, scannable Feishu Card 2.0 hourly status report."""
import argparse
import datetime as dt
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TASK_DIR = os.path.dirname(SCRIPT_DIR)
STATE_DIR = os.path.join(TASK_DIR, "state")
DEFAULT_LOG = os.path.join(STATE_DIR, "last_patrol_output.txt")
NOTIFY_SCRIPT = os.path.join(SCRIPT_DIR, "notify_feishu.py")
EXPIRY_SCRIPT = os.path.join(SCRIPT_DIR, "check_ip_subnet_expiry.py")
CST = dt.timezone(dt.timedelta(hours=8))


def rx(pattern, text, default=None):
    m = re.search(pattern, text, re.MULTILINE)
    return m if m else default


def fmt_wan(n: int) -> str:
    if n >= 10000:
        return f"{n / 10000:.1f} 万"
    return f"{n:,}"


def fmt_wan_compact(n: int) -> str:
    if n >= 10000:
        return f"{n / 10000:.1f}万"
    return f"{n:,}"


def parse_patrol(text: str):
    data = {
        "round": "?",
        "ts": dt.datetime.now(CST).strftime("%Y-%m-%d %H:%M CST"),
        "audit_result": None,
        "audit_summary": "",
        "kp_live": 0,
        "kp_total": 123,
        "kp_conns": 0,
        "kp_bh": 0,
        "kp_weak": 0,
        "kp_silent_drain": 0,
        "zen_silent_drain": 0,
        "kp_fra_ru": None,
        "kp_mrs_ru": None,
        "kp_all_ru": None,
        "kp_all_ios": None,
        "kp_cpu_avg": None,
        "kp_cpu_max": None,
        "kp_cpu_ge70": 0,
        "kp_cpu_ge80": 0,
        "kp_mem_max": None,
        "kp_mem_ge75": 0,
        "kp_mem_ge85": 0,
        "kp_fra_cpu_max": None,
        "kp_fra_mem_max": None,
        "kp_mrs_cpu_max": None,
        "kp_mrs_mem_max": None,
        "kp_4c_cpu_avg": None,
        "kp_4c_cpu_p90": None,
        "kp_2c_cpu_avg": None,
        "kp_2c_cpu_p90": None,
        "kp_tx_total": 0.0,
        "kp_tx_fra": 0.0,
        "kp_tx_mrs": 0.0,
        "kp_1h_tb": 0.0,
        "kp_24h_tb": 0.0,
        "kp_fra_16k_crit": 0,
        "kp_fra_16k_conf": 0,
        "kp_fra_16k_warn": 0,
        "kp_fra_0b": 0,
        "kp_mrs_16k_crit": 0,
        "kp_mrs_16k_conf": 0,
        "kp_mrs_16k_warn": 0,
        "kp_mrs_0b": 0,
        "scan_2c4g_shown": 0,
        "zen_live": 0,
        "zen_total": 30,
        "zen_healthy": 0,
        "zen_conns": 0,
        "zen_ru_1h": None,
        "zen_ios_1h": None,
        "zen_ru_15m": None,
        "zen_cpu_avg": None,
        "zen_cpu_p90": None,
        "zen_cpu_max": None,
        "zen_cpu_ge70": 0,
        "zen_cpu_ge80": 0,
        "zen_mem_max": None,
        "zen_mem_ge75": 0,
        "zen_mem_ge85": 0,
        "zen_tx": 0.0,
        "zen_1h_tb": 0.0,
        "zen_24h_tb": 0.0,
        "zen_16k_crit": 0,
        "zen_16k_warn": 0,
        "zen_0b": 0,
        "zen_arms": {},
        "zen_alerts_none": True,
        "zen_crit_cnt": 0,
        "zen_warn_cnt": 0,
        "expiry_tracked": None,
        "expiry_due": 0,
        "expiry_next": "",
    }

    m = rx(r"AUDIT_RESULT:\s*(\w+)", text)
    if m:
        data["audit_result"] = m.group(1)
    m = rx(r"CLOUD_EIPS_TOTAL:\s*total=(\d+),\s*bound=(\d+),\s*unbound=(\d+).*diff=(\d+)", text)
    if m:
        data["audit_summary"] = f"{m.group(2)}/{m.group(1)} · unbound={m.group(3)} · diff={m.group(4)}"

    m = rx(r"KAOPU FLEET MONITOR ROUND #(\d+) @ ([0-9-]+ [0-9:]+ CST)", text)
    if m:
        data["round"] = m.group(1)
        data["ts"] = m.group(2)

    m = rx(r"LIVE:\s*(\d+)/(\d+)\s*\|\s*TOTAL_CONNS:\s*([\d,]+)\s*\|\s*BH:\s*(\d+)\s*\|\s*WEAK:\s*(\d+)", text)
    if m:
        data["kp_live"] = int(m.group(1))
        data["kp_total"] = int(m.group(2))
        data["kp_conns"] = int(m.group(3).replace(",", ""))
        data["kp_bh_raw"] = int(m.group(4))
        data["kp_weak_raw"] = int(m.group(5))
        data["kp_bh"] = 0
        data["kp_weak"] = 0
        # Only count mainline production vless_grpc:2083/:8443 nodes as BH/WEAK;
        # A/B TLS/REALITY/WS/Vision/HTTPUp control arms should not trigger production alarms.
        bh_sec = re.search(r"CONFIRMED / SUSPECTED BLACKHOLES.*?\n(.*?)(?:\n--- |\n=== |\Z)", text, re.S)
        if bh_sec:
            data["kp_bh"] = len(re.findall(r"^\s+\d+\.\d+\.\d+\.\d+\s+gRPC:(?:2083|8443)\b", bh_sec.group(1), re.M))
        wk_sec = re.search(r"MATURE WEAK NODES.*?\n(.*?)(?:\n--- |\n=== |\Z)", text, re.S)
        if wk_sec:
            data["kp_weak"] = len(re.findall(r"^\s+\d+\.\d+\.\d+\.\d+\s+gRPC:(?:2083|8443)\b", wk_sec.group(1), re.M))

    m = rx(r"SILENT_DRAIN:\s*(\d+)", text)
    if m:
        data["kp_silent_drain"] = int(m.group(1))
    m = rx(r"ZENLAYER SILENT DRAIN / SURVIVOR-BIAS WATCH \((\d+)\)", text)
    if m:
        data["zen_silent_drain"] = int(m.group(1))
    m = rx(r"fr-marseille-1\s+cnt=\d+\s+All=\s*([\d.]+)%", text)
    if m:
        data["kp_mrs_ru"] = float(m.group(1))
    m = rx(r"ger-frankfurt-1\s+cnt=\d+\s+All=\s*([\d.]+)%", text)
    if m:
        data["kp_fra_ru"] = float(m.group(1))
    m = rx(r"gRPC:2083\s+cnt=\d+\s+All=\s*([\d.]+)%(?:.*?iOS=\s*([\d.]+)%)?", text)
    if m:
        data["kp_all_ru"] = float(m.group(1))
        if m.group(2):
            data["kp_all_ios"] = float(m.group(2))

    m = rx(r"45/130/135 active=\d+ live=\d+, shown\(<82% or N=0\):\s*(\d+)", text)
    if m:
        data["scan_2c4g_shown"] = int(m.group(1))

    m = rx(
        r"ALL \d+ VMs\s+cnt=\d+\s*\|\s*CPU avg=\s*([\d.]+)% p90=\s*[\d.]+% max=\s*([\d.]+)% \(steal=\s*[\d.]+% >=70:(\d+) >=80:(\d+)\)\s*\|\s*MEM avg=\s*[\d.]+% p90=\s*[\d.]+% max=\s*([\d.]+)% \(>=75:(\d+) >=85:(\d+)\)",
        text,
    )
    if m:
        data["kp_cpu_avg"] = float(m.group(1))
        data["kp_cpu_max"] = float(m.group(2))
        data["kp_cpu_ge70"] = int(m.group(3))
        data["kp_cpu_ge80"] = int(m.group(4))
        data["kp_mem_max"] = float(m.group(5))
        data["kp_mem_ge75"] = int(m.group(6))
        data["kp_mem_ge85"] = int(m.group(7))

    m = rx(r"^\s*4C8G\s+cnt=\d+\s*\|\s*CPU avg=\s*([\d.]+)% p90=\s*([\d.]+)%", text)
    if m:
        data["kp_4c_cpu_avg"] = float(m.group(1))
        data["kp_4c_cpu_p90"] = float(m.group(2))
    m = rx(r"^\s*2C4G\s+cnt=\d+\s*\|\s*CPU avg=\s*([\d.]+)% p90=\s*([\d.]+)%", text)
    if m:
        data["kp_2c_cpu_avg"] = float(m.group(1))
        data["kp_2c_cpu_p90"] = float(m.group(2))

    m = rx(r"ger-frankfurt-1\s+cnt=\d+\s*\|\s*CPU avg=\s*[\d.]+% p90=\s*[\d.]+% max=\s*([\d.]+)%.*MEM avg=\s*[\d.]+% p90=\s*[\d.]+% max=\s*([\d.]+)%", text)
    if m:
        data["kp_fra_cpu_max"] = float(m.group(1))
        data["kp_fra_mem_max"] = float(m.group(2))
    m = rx(r"fr-marseille-1\s+cnt=\d+\s*\|\s*CPU avg=\s*[\d.]+% p90=\s*[\d.]+% max=\s*([\d.]+)%.*MEM avg=\s*[\d.]+% p90=\s*[\d.]+% max=\s*([\d.]+)%", text)
    if m:
        data["kp_mrs_cpu_max"] = float(m.group(1))
        data["kp_mrs_mem_max"] = float(m.group(2))

    m = rx(r"ALL \d+ VMs\s+cnt=\d+\s*\|\s*TX sum=\s*([\d.]+) Gbps", text)
    if m:
        data["kp_tx_total"] = float(m.group(1))
    m = rx(r"ger-frankfurt-1\s+cnt=\d+\s*\|\s*TX sum=\s*([\d.]+) Gbps", text)
    if m:
        data["kp_tx_fra"] = float(m.group(1))
    m = rx(r"fr-marseille-1\s+cnt=\d+\s*\|\s*TX sum=\s*([\d.]+) Gbps", text)
    if m:
        data["kp_tx_mrs"] = float(m.group(1))

    m = rx(r"Last 1h \(60m, \d+ IPs\)\s*:\s*Total=([\d.]+) TB", text)
    if m:
        data["kp_1h_tb"] = float(m.group(1))
    m = rx(r"Last 24h \(24h, \d+ IPs\):\s*Total=([\d.]+) TB", text)
    if m:
        data["kp_24h_tb"] = float(m.group(1))

    m = rx(r"fr-marseille-1\s+eips=\d+.*CRIT=(\d+)\(conf>=2:(\d+)\)\s*WARN=(\d+)(?:.*?\(0B:(\d+)\))?", text)
    if m:
        data["kp_mrs_16k_crit"] = int(m.group(1))
        data["kp_mrs_16k_conf"] = int(m.group(2))
        data["kp_mrs_16k_warn"] = int(m.group(3))
        if m.group(4):
            data["kp_mrs_0b"] = int(m.group(4))
    m = rx(r"ger-frankfurt-1\s+eips=\d+.*CRIT=(\d+)\(conf>=2:(\d+)\)\s*WARN=(\d+)(?:.*?\(0B:(\d+)\))?", text)
    if m:
        data["kp_fra_16k_crit"] = int(m.group(1))
        data["kp_fra_16k_conf"] = int(m.group(2))
        data["kp_fra_16k_warn"] = int(m.group(3))
        if m.group(4):
            data["kp_fra_0b"] = int(m.group(4))

    zen_sec = text.split("=== ZENLAYER_20 ===")[-1] if "=== ZENLAYER_20 ===" in text else ""
    if zen_sec:
        m = rx(r"LIVE:\s*(\d+)/(\d+)\s*\|\s*HEALTHY\(h=10\):\s*(\d+)/\d+\s*\|\s*TOTAL_CONNS:\s*([\d,]+)", zen_sec)
        if m:
            data["zen_live"] = int(m.group(1))
            data["zen_total"] = int(m.group(2))
            data["zen_healthy"] = int(m.group(3))
            data["zen_conns"] = int(m.group(4).replace(",", ""))
        m = rx(r"ALL_RU_1H\s+All=\s*([\d.]+)%(?:.*?iOS=\s*([\d.]+)%)?", zen_sec)
        if m:
            data["zen_ru_1h"] = float(m.group(1))
            if m.group(2):
                data["zen_ios_1h"] = float(m.group(2))
        m = rx(r"ALL_RU_15M\s+All=\s*([\d.]+)%", zen_sec)
        if m:
            data["zen_ru_15m"] = float(m.group(1))
        m = rx(
            r"CPU/MEM \(rep=\d+/\d+\)\s*\|\s*CPU avg=\s*([\d.]+)% p90=\s*([\d.]+)% max=\s*([\d.]+)% \(steal=\s*[\d.]+% >=70:(\d+) >=80:(\d+)\)\s*\|\s*MEM avg=\s*[\d.]+% p90=\s*[\d.]+% max=\s*([\d.]+)% \(>=75:(\d+) >=85:(\d+)\)",
            zen_sec,
        )
        if m:
            data["zen_cpu_avg"] = float(m.group(1))
            data["zen_cpu_p90"] = float(m.group(2))
            data["zen_cpu_max"] = float(m.group(3))
            data["zen_cpu_ge70"] = int(m.group(4))
            data["zen_cpu_ge80"] = int(m.group(5))
            data["zen_mem_max"] = float(m.group(6))
            data["zen_mem_ge75"] = int(m.group(7))
            data["zen_mem_ge85"] = int(m.group(8))
        m = rx(r"NIC BW.*TX sum=\s*([\d.]+) Gbps", zen_sec)
        if m:
            data["zen_tx"] = float(m.group(1))
        m = rx(r"TRAFFIC 1h \(\d+ IPs\):\s*Total=([\d.]+) TB", zen_sec)
        if m:
            data["zen_1h_tb"] = float(m.group(1))
        m = rx(r"TRAFFIC 24h \(\d+ IPs\):\s*Total=([\d.]+) TB", zen_sec)
        if m:
            data["zen_24h_tb"] = float(m.group(1))
        m = rx(r"16KB SCAN.*CRIT=(\d+)\s+WARN=(\d+)(?:\s+0B_NOISE=(\d+))?", zen_sec)
        if m:
            data["zen_16k_crit"] = int(m.group(1))
            data["zen_16k_warn"] = int(m.group(2))
            if m.group(3):
                data["zen_0b"] = int(m.group(3))
        data["zen_alerts_none"] = "ZENLAYER ALERTS: NONE" in zen_sec
        data["zen_crit_cnt"] = len(re.findall(r"^\s*🔴\s+", zen_sec, re.MULTILINE))
        data["zen_warn_cnt"] = len(re.findall(r"^\s*🟡\s+", zen_sec, re.MULTILINE))
        for arm_key, label in [
            ("PROD-B2-gRPC-2083", "主力B2"),
            ("AB-B-gRPC-8443", "8443"),
            ("AB-C-gRPC-Reality-2083", "gRPC+Reality"),
            ("AB-D-Vision-443", "Vision:443"),
            ("AB-D-Vision-2083", "Vision:2083"),
            ("AB-E-WS-TLS-2443", "WS:2443"),
        ]:
            am = rx(rf"{re.escape(arm_key)}\s+\d+/\d+\s+c=\s*\d+\s*\|\s*15m=\s*([\d.]+)%", zen_sec)
            if am:
                data["zen_arms"][label] = float(am.group(1))

    m = rx(r"TRACKED:\s*(\d+) subnets \| DUE_SOON\(<=2d\):\s*(\d+) \| NEXT_DUE:\s*([^\n]+)", text)
    if m:
        data["expiry_tracked"] = int(m.group(1))
        data["expiry_due"] = int(m.group(2))
        data["expiry_next"] = m.group(3).strip()

    return data


def enrich_expiry_if_missing(data):
    if data["expiry_tracked"] is not None:
        return
    if not os.path.exists(EXPIRY_SCRIPT):
        return
    proc = subprocess.run([sys.executable, EXPIRY_SCRIPT], capture_output=True, text=True)
    m = rx(r"TRACKED:\s*(\d+) subnets \| DUE_SOON\(<=2d\):\s*(\d+) \| NEXT_DUE:\s*([^\n]+)", proc.stdout or "")
    if m:
        data["expiry_tracked"] = int(m.group(1))
        data["expiry_due"] = int(m.group(2))
        data["expiry_next"] = m.group(3).strip()


def status_pill(ok: bool, warn: bool = False, text_ok: str = "🟢 正常", text_warn: str = "🟡 观察", text_err: str = "🔴 异常"):
    if not ok:
        return text_err
    if warn:
        return text_warn
    return text_ok


def main():
    ap = argparse.ArgumentParser(description="Send a polished Feishu Card 2.0 hourly status report.")
    ap.add_argument("--input", default=DEFAULT_LOG, help="Patrol log file (default: state/last_patrol_output.txt)")
    ap.add_argument("--audit-result", default="", help="Override EIP audit status (e.g. PASS / FAIL)")
    ap.add_argument("--audit-summary", default="", help="Optional EIP audit summary text")
    ap.add_argument("--note", default="", help="Optional extra one-line operator note")
    ap.add_argument("--dedupe-suffix", default="", help="Optional suffix for dedupe key (e.g. v2)")
    ap.add_argument("--force", action="store_true", help="Bypass hourly dedupe cooldown")
    ap.add_argument("--dry-run", action="store_true", help="Preview generated Card 2.0 JSON without POSTing")
    args = ap.parse_args()

    if not os.path.exists(args.input):
        print(f"ERROR: patrol log not found: {args.input}", file=sys.stderr)
        sys.exit(2)

    with open(args.input, "r", encoding="utf-8", errors="replace") as f:
        raw_text = f.read()

    d = parse_patrol(raw_text)
    if args.audit_result:
        d["audit_result"] = args.audit_result
    if args.audit_summary:
        d["audit_summary"] = args.audit_summary
    enrich_expiry_if_missing(d)

    total_live = d["kp_live"] + d["zen_live"]
    total_eips = d["kp_total"] + d["zen_total"]
    total_vms = max(0, d["kp_total"] - 2) + d["zen_total"]
    total_conns = d["kp_conns"] + d["zen_conns"]
    total_tx = d["kp_tx_total"] + d["zen_tx"]
    total_1h_tb = d["kp_1h_tb"] + d["zen_1h_tb"]
    total_24h_tb = d["kp_24h_tb"] + d["zen_24h_tb"]
    total_crit_16k = d["kp_fra_16k_crit"] + d["kp_mrs_16k_crit"] + d["zen_16k_crit"]
    total_conf_16k = d["kp_fra_16k_conf"] + d["kp_mrs_16k_conf"]
    total_warn_16k = d["kp_fra_16k_warn"] + d["kp_mrs_16k_warn"] + d["zen_16k_warn"]
    total_0b_noise = d["kp_fra_0b"] + d["kp_mrs_0b"] + d["zen_0b"]
    total_cpu_ge80 = d["kp_cpu_ge80"] + d["zen_cpu_ge80"]
    total_cpu_ge70 = d["kp_cpu_ge70"] + d["zen_cpu_ge70"]
    total_mem_ge75 = d["kp_mem_ge75"] + d["zen_mem_ge75"]
    total_mem_ge85 = d["kp_mem_ge85"] + d["zen_mem_ge85"]
    total_silent_drain = d["kp_silent_drain"] + d["zen_silent_drain"]
    offline_cnt = max(0, total_eips - total_live)

    # Tiered severity policy (user rule: <=5% of total servers with self-healable issues MUST stay GREEN):
    # Let pct5_max = int(total_eips * 0.05)  (e.g. 7 for 153 EIPs -> <=5% is 0..7, >5% is >=8)
    # Let pct10_max = max(pct5_max + 1, int(total_eips * 0.10)) (e.g. 15 for 153 EIPs -> >10% is >=16)
    # - RED (P0): Major negative impact — affected servers >10% (offline/BH/Zen-crit/confirmed 16KB),
    #             any main cluster 1h RU <80%, or severe overload (spec CPU avg>=80% or MEM>=85% >5%).
    # - YELLOW (WARN): Affected servers >5% and <=10% (or unverified silent drain >10%),
    #             OR cluster-wide / human-decision issues automation cannot handle alone:
    #             any main cluster 1h RU in [80%, 85%),
    #             capacity scaling decision needed (spec CPU avg>=65% or p90>=80%, MEM>=75% >5%, or >=3 MEM>=85%),
    #             EIP audit != PASS, or IP subnet due <=2d.
    # - GREEN (OK): Everything else — including <=5% servers (currently <=7 of 153) with localized issues
    #             automation can self-heal/rotate, minor WARN_16K, low-traffic off-peak silent-drain watch,
    #             transient small-sample ripples, or CPU>=70% under scaling threshold.
    pct5_max = max(1, int(total_eips * 0.05))
    pct10_max = max(pct5_max + 1, int(total_eips * 0.10))
    affected_cnt = offline_cnt + d["kp_bh"] + d["zen_crit_cnt"] + total_conf_16k + d["kp_weak"]
    affected_pct = (affected_cnt / total_eips * 100.0) if total_eips > 0 else 0.0

    spec_cpu_avgs = [v for v in (d["kp_4c_cpu_avg"], d["kp_2c_cpu_avg"], d["zen_cpu_avg"]) if v is not None]
    spec_cpu_p90s = [v for v in (d["kp_4c_cpu_p90"], d["kp_2c_cpu_p90"], d["zen_cpu_p90"]) if v is not None]
    cluster_rus = [
        (name, val)
        for name, val in (
            ("靠谱云 FRA", d["kp_fra_ru"]),
            ("靠谱云 MRS", d["kp_mrs_ru"]),
            ("Zenlayer FRA", d["zen_ru_1h"]),
        )
        if val is not None
    ]

    red_reasons = []
    if affected_cnt > pct10_max or offline_cnt > pct10_max or d["kp_bh"] > pct10_max:
        red_reasons.append(f"异常节点超过 10%（合计 {affected_cnt}/{total_eips}·{affected_pct:.1f}%，失联:{offline_cnt} / 黑洞:{d['kp_bh']} / 16KB实锤:{total_conf_16k}）")
    low_ru_red = [f"{n} {v:.1f}%" for n, v in cluster_rus if v < 80.0]
    if low_ru_red:
        red_reasons.append(f"集群 1h 连通率跌破 80%（{'、'.join(low_ru_red)}）")
    if total_conf_16k > pct10_max or total_crit_16k > pct10_max:
        red_reasons.append(f"大面积 16KB 截断超 10%（实锤:{total_conf_16k} / CRIT:{total_crit_16k}）")
    if any(v >= 80.0 for v in spec_cpu_avgs) or total_mem_ge85 > pct5_max:
        red_reasons.append("集群资源严重过载（面临雪崩/OOM风险）")

    yellow_reasons = []
    if not red_reasons:
        if affected_cnt > pct5_max:
            yellow_reasons.append(f"异常节点超 5%（{affected_cnt}/{total_eips}·{affected_pct:.1f}%，失联:{offline_cnt} / 黑洞:{d['kp_bh']} / 弱节点:{d['kp_weak']} / 16KB实锤:{total_conf_16k}）")
        low_ru_yellow = [f"{n} {v:.1f}%" for n, v in cluster_rus if 80.0 <= v < 85.0]
        if low_ru_yellow:
            yellow_reasons.append(f"集群 1h 连通率偏低（{'、'.join(low_ru_yellow)}）")
        if total_crit_16k > pct5_max and affected_cnt <= pct5_max:
            yellow_reasons.append(f"批量 16KB 截断预警超 5%（CRIT:{total_crit_16k}/{total_eips}）")
        if total_silent_drain > pct10_max:
            yellow_reasons.append(f"大面积疑似静默摘流超 10%（{total_silent_drain}/{total_eips} 台）")
        if any(v >= 75.0 for v in spec_cpu_avgs) or any(v >= 85.0 for v in spec_cpu_p90s) or total_mem_ge75 > pct5_max or total_mem_ge85 >= 3:
            yellow_reasons.append("容量触及扩容评估线")
        if d["audit_result"] and d["audit_result"] != "PASS":
            yellow_reasons.append(f"EIP 对账未通过（{d['audit_result']}）")
        if d["expiry_due"] > 0:
            yellow_reasons.append(f"{d['expiry_due']} 个 IP 段 ≤2 天到期需确认续订")

    has_red = bool(red_reasons)
    has_yellow = bool(yellow_reasons)

    if has_red:
        level = "P0"
        title = f"🔴 重大异常告警｜{total_live}/{total_eips} 在线 · {total_tx:.2f} Gbps"
        header_tag = "重大异常"
        risk_main = "<font color='red'>**重大异常 · 需立即处置**</font>"
        verdict = f"触发重大故障红线：{'；'.join(red_reasons)}。请立即介入排查并按 SOP 处置。"
    elif has_yellow:
        level = "WARN"
        title = f"🟡 存在需关注项｜{total_live}/{total_eips} 在线 · {total_tx:.2f} Gbps"
        header_tag = "需关注"
        risk_main = f"<font color='orange'>**{len(yellow_reasons)} 项需人工关注**</font>"
        verdict = f"整体业务仍可承压，但存在需人工关注/确认项：{'；'.join(yellow_reasons)}。"
    else:
        level = "OK"
        title = f"🟢 全网运行健康｜{total_live}/{total_eips} 在线 · {total_tx:.2f} Gbps"
        header_tag = "整点播报"
        minor_cnt = total_warn_16k + total_crit_16k + affected_cnt + d["zen_warn_cnt"]
        if minor_cnt > 0:
            risk_main = "<font color='green'>**无需介入 · 局部自动跟踪/自愈**</font>"
            verdict = f"双云商 {total_vms} VM / {total_eips} EIP 整体运行健康、无需人工介入；少量局部波动（≤5%）由系统自动跟踪与自愈处置。"
        else:
            risk_main = "<font color='green'>**0 异常 · 无需介入**</font>"
            verdict = f"双云商 {total_vms} VM / {total_eips} EIP 全部在线健康、连通率与资源水位充裕，无需人工介入。"

    audit_part = f" · EIP 对账 {d['audit_result']}" if d["audit_result"] else ""
    ts_short = d["ts"][:16] + " CST" if len(d["ts"]) >= 16 else d["ts"]
    subtitle = f"{ts_short} · Round #{d['round']}{audit_part}"

    # KPI 4 tiles (2x2)
    online_color = "green" if offline_cnt <= pct5_max else ("orange" if offline_cnt <= pct10_max else "red")
    kp_ru_s = f"{d['kp_all_ru']:.1f}%" + (f"(iOS {d['kp_all_ios']:.1f}%)" if d["kp_all_ios"] is not None else "") if d["kp_all_ru"] is not None else "—"
    zen_ru_s = f"{d['zen_ru_1h']:.1f}%" + (f"(iOS {d['zen_ios_1h']:.1f}%)" if d["zen_ios_1h"] is not None else "") if d["zen_ru_1h"] is not None else "—"
    drain_note = f" · 摘流:{total_silent_drain}" if total_silent_drain > pct10_max else ""
    noise_note = f" · 0B噪波:{total_0b_noise}" if total_0b_noise > 0 else ""
    kv_list = [
        f"全网在线 & 1h 连通率=<font color='{online_color}'>**{total_live} / {total_eips}**</font>;;靠谱云 {kp_ru_s} · Zenlayer {zen_ru_s}",
        f"实时出口 & 活跃连接=**{total_tx:.2f} Gbps**;;并发 {fmt_wan(total_conns)} 连接",
        f"业务流量（1h / 24h）=**{total_1h_tb:.2f} TB** / 1h;;近 24h 累计 {total_24h_tb:.2f} TB",
        f"风险 & 容量水位={risk_main};;16KB {total_crit_16k}/{total_warn_16k}{noise_note}{drain_note} · CPU≥70%:{total_cpu_ge70} · MEM≥75%:{total_mem_ge75}",
    ]

    # Clean 6-column table (align cluster pills with the same <=5% Green / >5% Yellow / >10% Red policy)
    fra_red = (d["kp_fra_ru"] is not None and d["kp_fra_ru"] < 80.0) or d["kp_fra_16k_conf"] > pct10_max or d["kp_fra_16k_crit"] > pct10_max
    fra_yel = (d["kp_fra_ru"] is not None and d["kp_fra_ru"] < 85.0) or d["kp_fra_16k_conf"] > pct5_max or d["kp_fra_16k_crit"] > pct5_max
    mrs_red = (d["kp_mrs_ru"] is not None and d["kp_mrs_ru"] < 80.0) or d["kp_mrs_16k_conf"] > pct10_max or d["kp_mrs_16k_crit"] > pct10_max
    mrs_yel = (d["kp_mrs_ru"] is not None and d["kp_mrs_ru"] < 85.0) or d["kp_mrs_16k_conf"] > pct5_max or d["kp_mrs_16k_crit"] > pct5_max
    kp_offline = max(0, d["kp_total"] - d["kp_live"])
    kp_aff = kp_offline + d["kp_bh"] + d["kp_weak"] + d["kp_fra_16k_conf"] + d["kp_mrs_16k_conf"]
    kp_red = kp_aff > pct10_max or fra_red or mrs_red
    kp_yel = kp_aff > pct5_max or d["kp_silent_drain"] > pct10_max or fra_yel or mrs_yel
    zen_offline = max(0, d["zen_total"] - d["zen_live"])
    zen_aff = zen_offline + d["zen_crit_cnt"] + d["zen_16k_crit"]
    zen_red = zen_aff > pct10_max or (d["zen_ru_1h"] is not None and d["zen_ru_1h"] < 80.0)
    zen_yel = zen_aff > pct5_max or d["zen_silent_drain"] > pct10_max or (d["zen_ru_1h"] is not None and d["zen_ru_1h"] < 85.0)

    fra_st = status_pill(not fra_red, fra_yel, "🟢 正常", "🟡 关注", "🔴 异常")
    mrs_st = status_pill(not mrs_red, mrs_yel, "🟢 正常", "🟡 关注", "🔴 异常")
    kp_st = status_pill(not kp_red, kp_yel, f"🟢 {d['kp_live']} EIP", f"🟡 {d['kp_live']} EIP", f"🔴 {d['kp_live']} EIP")
    zen_st = status_pill(not zen_red, zen_yel, f"🟢 {d['zen_live']} EIP", f"🟡 {d['zen_live']} EIP", f"🔴 {d['zen_live']} EIP")
    all_st = status_pill(not has_red, has_yellow, f"🟢 {total_live} EIP", f"🟡 {total_live} EIP", f"🔴 {total_live} EIP")

    fra_ru = f"**{d['kp_fra_ru']:.1f}%**" if d["kp_fra_ru"] is not None else "—"
    mrs_ru = f"**{d['kp_mrs_ru']:.1f}%**" if d["kp_mrs_ru"] is not None else "—"
    kp_ru = f"**{d['kp_all_ru']:.1f}%**" if d["kp_all_ru"] is not None else "—"
    zen_ru = f"**{d['zen_ru_1h']:.1f}%**" if d["zen_ru_1h"] is not None else "—"

    fra_res = f"{d['kp_fra_cpu_max']:.0f}% / {d['kp_fra_mem_max']:.0f}%" if d["kp_fra_cpu_max"] is not None else "—"
    mrs_res = f"{d['kp_mrs_cpu_max']:.0f}% / {d['kp_mrs_mem_max']:.0f}%" if d["kp_mrs_cpu_max"] is not None else "—"
    kp_res = f"{d['kp_cpu_max']:.0f}% / {d['kp_mem_max']:.0f}%" if d["kp_cpu_max"] is not None else "—"
    zen_res = f"{d['zen_cpu_max']:.0f}% / {d['zen_mem_max']:.0f}%" if d["zen_cpu_max"] is not None else "—"
    all_res = "0 台超标" if (total_cpu_ge80 == 0 and total_mem_ge75 == 0) else f"C80:{total_cpu_ge80} M75:{total_mem_ge75}"

    kp_16k = f"{d['kp_fra_16k_crit'] + d['kp_mrs_16k_crit']}/{d['kp_fra_16k_warn'] + d['kp_mrs_16k_warn']}"

    body_lines = [
        "**双云商分集群明细**",
        "| 集群 | 状态 | RU 1h | 实时出口 / 连接 | CPU/MEM 峰值 | 16KB |",
        "|---|:---:|---:|---:|---:|:---:|",
        f"| 靠谱云 FRA (82) | {fra_st} | {fra_ru} | {d['kp_tx_fra']:.1f} Gbps | {fra_res} | {d['kp_fra_16k_crit']}/{d['kp_fra_16k_warn']} |",
        f"| 靠谱云 MRS (41) | {mrs_st} | {mrs_ru} | {d['kp_tx_mrs']:.1f} Gbps | {mrs_res} | {d['kp_mrs_16k_crit']}/{d['kp_mrs_16k_warn']} |",
        f"| 靠谱云小计 | {kp_st} | {kp_ru} | {d['kp_tx_total']:.1f}G · {fmt_wan_compact(d['kp_conns'])} | {kp_res} | {kp_16k} |",
        f"| Zenlayer FRA ({d['zen_total']}) | {zen_st} | {zen_ru} | {d['zen_tx']:.1f}G · {fmt_wan_compact(d['zen_conns'])} | {zen_res} | {d['zen_16k_crit']}/{d['zen_16k_warn']} |",
        f"| **全网合计** | **{all_st}** | **—** | **{total_tx:.1f}G · {fmt_wan_compact(total_conns)}** | **{all_res}** | **{total_crit_16k}/{total_warn_16k}** |",
        "",
        "---",
        f"**📋 巡检结论**：{verdict}",
    ]

    if d["kp_4c_cpu_avg"] is not None and d["kp_2c_cpu_avg"] is not None:
        audit_note = f"｜EIP 对账 `{d['audit_result']}`（{d['audit_summary']}）" if d["audit_result"] and d["audit_summary"] else ""
        body_lines.append(
            f"**⚙️ 容量与对账**：靠谱云 4C8G 均 CPU `{d['kp_4c_cpu_avg']:.1f}%` · 2C4G `{d['kp_2c_cpu_avg']:.1f}%`｜Zenlayer 均 CPU `{d['zen_cpu_avg']:.1f}%`{audit_note}"
        )

    if d["zen_arms"]:
        arms_str = " · ".join(f"{k} `{v:.1f}%`" for k, v in d["zen_arms"].items())
        zen_15m_s = f"{d['zen_ru_15m']:.1f}%" if d["zen_ru_15m"] is not None else "—"
        body_lines.append(f"**📡 Zenlayer 15m（`{zen_15m_s}`）**：{arms_str}")

    if d["expiry_tracked"] is not None:
        exp_icon = "🟠" if d["expiry_due"] > 0 else "🟢"
        exp_status = f"有 {d['expiry_due']} 段 ≤2 天到期（已触发续订提醒）" if d["expiry_due"] > 0 else "无 2 天内到期"
        body_lines.append(f"**📅 IP 段到期（在册 {d['expiry_tracked']} 段）**：{exp_icon} {exp_status}｜最近：`{d['expiry_next']}`")

    if args.note:
        body_lines.append(f"**📝 补充说明**：{args.note}")

    now_cst = dt.datetime.now(CST)
    dedupe_key = ""
    if not args.force:
        suffix = f"-{args.dedupe_suffix}" if args.dedupe_suffix else ""
        dedupe_key = f"hourly-fleet-summary-{now_cst.strftime('%Y%m%d-%H')}{suffix}"

    cmd = [
        sys.executable,
        NOTIFY_SCRIPT,
        "--level",
        level,
        "--header-tag",
        header_tag,
        "--no-level-prefix",
        "--title",
        title,
        "--subtitle",
        subtitle,
        "--footer",
        "每小时整点自动播报 · 重大故障 / 16KB 实锤 / IP 段临期（提前 2 天）实时推送",
        "--body",
        "\n".join(body_lines),
    ]
    for kv in kv_list:
        cmd.extend(["--kv", kv])
    if dedupe_key:
        cmd.extend(["--dedupe-key", dedupe_key, "--cooldown-sec", "3600"])
    if args.dry_run:
        cmd.append("--dry-run")

    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.stdout:
        print(proc.stdout.strip())
    if proc.stderr:
        print(proc.stderr.strip(), file=sys.stderr)
    sys.exit(proc.returncode)


if __name__ == "__main__":
    main()
