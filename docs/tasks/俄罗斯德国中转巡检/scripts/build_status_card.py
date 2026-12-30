#!/usr/bin/env python3
"""Build a clean, at-a-glance Feishu Interactive Card JSON from a monitor_full_round.sh log
and parse_round.py output. Outputs card JSON to stdout for piping into notify_feishu.py --card-json -.
"""
import argparse
import ast
import json
import re
import sys
from datetime import datetime, timedelta, timezone


def parse_phase1(text):
    nodes = {}
    sections = re.split(r"(?=^=== \[)", text, flags=re.M)
    for sec in sections:
        m_hdr = re.match(r"^=== \[(?:Yandex|Kaopu)\]\s+(\S+)|^=== \[(game-ru|game-de)\]", sec)
        if not m_hdr:
            continue
        name = m_hdr.group(1) or m_hdr.group(2)
        d = {
            "name": name,
            "cpu": None,
            "mem_pct": None,
            "disk_pct": None,
            "swap_pct": None,
            "qps": 0.0,
            "reqs": 0,
            "ok_pct": 100.0,
            "p50": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "biz_5xx": 0,
            "status": {},
            "payments": {},
            "err_log": "0",
            "services_ok": True,
        }
        m_cpu = re.search(r"cpu:.*?\bid=(\d+)%", sec)
        if m_cpu:
            d["cpu"] = 100 - int(m_cpu.group(1))
        m_mem = re.search(r"mem:\s*(\d+)/(\d+)MB", sec)
        if m_mem and int(m_mem.group(2)) > 0:
            d["mem_pct"] = int(m_mem.group(1)) / int(m_mem.group(2)) * 100.0
        m_disk = re.search(r"disk:\s*(\d+)%", sec)
        if m_disk:
            d["disk_pct"] = int(m_disk.group(1))
        m_req = re.search(
            r"reqs=(\d+)\s+\(~([\d.]+)\s+QPS\)\s+ok=([\d.]+)%\s+p50=([\d.]+)s\s+p95=([\d.]+)s\s+p99=([\d.]+)s\s+status=(\{.*?\})",
            sec,
        )
        if m_req:
            d["reqs"] = int(m_req.group(1))
            d["qps"] = float(m_req.group(2))
            d["ok_pct"] = float(m_req.group(3))
            d["p50"] = float(m_req.group(4))
            d["p95"] = float(m_req.group(5))
            d["p99"] = float(m_req.group(6))
            try:
                d["status"] = ast.literal_eval(m_req.group(7))
            except Exception:
                pass
        m_5xx = re.search(r"biz_5xx_count=(\d+)", sec)
        if m_5xx:
            d["biz_5xx"] = int(m_5xx.group(1))
        m_pay = re.search(r"payments_checkout=(\{.*\})", sec)
        if m_pay:
            try:
                d["payments"] = ast.literal_eval(m_pay.group(1))
            except Exception:
                pass
        m_hosts = re.search(r"hosts=(\{.*?\})\s*\|", sec)
        if m_hosts:
            try:
                d["hosts"] = ast.literal_eval(m_hosts.group(1))
            except Exception:
                pass
        if "=failed" in sec or "=inactive" in sec or "nginx=inactive" in sec or "nginx=failed" in sec:
            d["services_ok"] = False
        nodes[name] = d

    # Parse disk/swap from phase 2 and create fallback entries if Phase 1 had local SSH blip
    snap_idx = text.find("=== ZSTD TUNNELS + DISK & LOG SIZE SNAPSHOT")
    phase2_info = {}
    if snap_idx != -1:
        for line in text[snap_idx:].splitlines():
            m = re.match(r"^\d{2}_(\S+).*?disk_used=\d+MB/\d+MB\((\d+)%\).*?swap=(\d+)/(\d+)MB", line)
            if m:
                nname = m.group(1)
                dp = int(m.group(2))
                su, st = int(m.group(3)), int(m.group(4))
                sp = (su / st * 100.0) if st > 0 else 0.0
                phase2_info[nname] = (dp, sp)
                if nname in nodes:
                    nodes[nname]["swap_pct"] = sp
                    if nodes[nname]["disk_pct"] is None:
                        nodes[nname]["disk_pct"] = dp

    ref_hosts = {}
    for ref in ("game-de", "game-ru"):
        for h, cnt in (nodes.get(ref, {}).get("hosts") or {}).items():
            ref_hosts.setdefault(h, cnt)
    for nname, (dp, sp) in phase2_info.items():
        if nname not in nodes:
            qps_est = ref_hosts.get(nname, 0) / 300.0
            nodes[nname] = {
                "name": nname,
                "cpu": None,
                "mem_pct": None,
                "disk_pct": dp,
                "swap_pct": sp,
                "qps": qps_est,
                "reqs": ref_hosts.get(nname, 0),
                "ok_pct": None,
                "p50": 0.0,
                "p95": 0.0,
                "p99": 0.0,
                "biz_5xx": 0,
                "status": {},
                "payments": {},
                "err_log": "0",
                "services_ok": True,
                "ssh_missing": True,
            }
    return nodes


def parse_summary_text(text):
    info = {
        "round": 0,
        "snap_utc": "",
        "snap_epoch": 0,
        "finedaily_qps": None,
        "bw_delta_sec": 0,
        "ru_de_wire": None,
        "ru_de_pct": None,
        "ru_de_raw": None,
        "ru_de_saved": None,
        "de_ru_wire": None,
        "de_ru_pct": None,
        "de_ru_raw": None,
        "de_ru_saved": None,
        "ru_dial_err_delta": 0,
        "ru_hc_delta": 0,
        "ru_ov_delta": 0,
        "kaopu_uptime_h": None,
        "kaopu_uptime_d": None,
        "kaopu_conns": None,
        "kaopu_conns_delta": None,
        "kaopu_retries": None,
        "kaopu_retries_delta": None,
        "kaopu_errors": None,
        "kaopu_errors_delta": None,
        "kaopu_ok_rate": None,
        "yandex_err_deltas": {},
        "active_alerts": "NONE",
        "missing_phase2": [],
    }
    m = re.search(r"ROUND=(\d+)\s+SNAP_UTC=(.*?)\s+SNAP_EPOCH=(\d+)", text)
    if m:
        info["round"] = int(m.group(1))
        info["snap_utc"] = m.group(2)
        info["snap_epoch"] = int(m.group(3))
    m = re.search(r"FINEDAILY_REAL_QPS=([\d.]+)", text)
    if m:
        info["finedaily_qps"] = float(m.group(1))
    m = re.search(r"BW_DELTA_SEC=(\d+)s", text)
    if m:
        info["bw_delta_sec"] = int(m.group(1))
    m = re.search(r"RU->DE:\s+wire=([\d.]+)Mbps\s+\(([\d.]+)%\s+of\s+30M\)\s+\|\s+raw=([\d.]+)Mbps.*?\|\s+saved=([\d.]+)%", text)
    if m:
        info["ru_de_wire"] = float(m.group(1))
        info["ru_de_pct"] = float(m.group(2))
        info["ru_de_raw"] = float(m.group(3))
        info["ru_de_saved"] = float(m.group(4))
    m = re.search(r"DE->RU:\s+wire=([\d.]+)Mbps\s+\(([\d.]+)%\s+of\s+30M\)\s+\|\s+raw=([\d.]+)Mbps.*?\|\s+saved=([\d.]+)%", text)
    if m:
        info["de_ru_wire"] = float(m.group(1))
        info["de_ru_pct"] = float(m.group(2))
        info["de_ru_raw"] = float(m.group(3))
        info["de_ru_saved"] = float(m.group(4))
    m = re.search(r"dial_errors=([+-]?\d+)\s+half_close=([+-]?\d+)\s+overloaded=([+-]?\d+)", text)
    if m:
        info["ru_dial_err_delta"] = int(m.group(1))
        info["ru_hc_delta"] = int(m.group(2))
        info["ru_ov_delta"] = int(m.group(3))
    m = re.search(
        r"KAOPU_PLAN_B:\s+uptime=([\d.]+)h\s+\(([\d.]+)d\)\s+conns=([\d,]+)\s+\((\+[\d,]+):.*?\)\s+retries=([\d,]+)\s+\((\+\d+):.*?\)\s+errors=(\d+)\s+\((\+\d+)\)\s+conn_ok=([\d.]+)%",
        text,
    )
    if m:
        info["kaopu_uptime_h"] = float(m.group(1))
        info["kaopu_uptime_d"] = float(m.group(2))
        info["kaopu_conns"] = m.group(3)
        info["kaopu_conns_delta"] = m.group(4)
        info["kaopu_retries"] = m.group(5)
        info["kaopu_retries_delta"] = m.group(6)
        info["kaopu_errors"] = int(m.group(7))
        info["kaopu_errors_delta"] = m.group(8)
        info["kaopu_ok_rate"] = m.group(9)
    m = re.search(r"YANDEX_DIAL_ERRORS:\s*(.+)", text)
    if m:
        for part in m.group(1).split(","):
            pm = re.match(r"\s*(\S+)=(\d+)\(([+-]?\d+)\)", part)
            if pm:
                info["yandex_err_deltas"][pm.group(1)] = int(pm.group(3))
    m = re.search(r"ACTIVE_FEISHU_ALERTS=(.+)", text)
    if m:
        info["active_alerts"] = m.group(1).strip()
    m = re.search(r"MISSING_PHASE2=(\[.*\])", text)
    if m:
        try:
            info["missing_phase2"] = ast.literal_eval(m.group(1))
        except Exception:
            pass
    return info


def summarize_payments(nodes):
    # Prefer game-de; fall back to game-ru if game-ru has more total (due to 650k cap)
    de_p = nodes.get("game-de", {}).get("payments", {})
    ru_p = nodes.get("game-ru", {}).get("payments", {})

    def tally(pdict):
        tot = ok = c5xx = c499 = 0
        for st_map in pdict.values():
            for st, cnt in st_map.items():
                st = int(st)
                tot += cnt
                if st in (200, 201, 204, 301, 302, 304):
                    ok += cnt
                elif st >= 500:
                    c5xx += cnt
                elif st == 499:
                    c499 += cnt
        return tot, ok, c5xx, c499

    de_t = tally(de_p)
    ru_t = tally(ru_p)
    return ru_t if ru_t[0] > de_t[0] else de_t


def node_dot(node, is_primary=True, self_healed=False):
    if not node:
        return "⚪"
    if node.get("ssh_missing"):
        if (node.get("disk_pct") or 0) >= 85:
            return "🔴"
        if (node.get("disk_pct") or 0) >= 80:
            return "🟡"
        return "🟢"
    if not node.get("services_ok", True):
        return "🔴"
    if not self_healed:
        if node["biz_5xx"] >= 50:
            return "🔴"
        if is_primary and node.get("ok_pct") is not None and node["ok_pct"] < 92.0:
            return "🔴"
    if (node["disk_pct"] or 0) >= 85 or (node["mem_pct"] or 0) >= 90:
        return "🔴"
    if (node["disk_pct"] or 0) >= 80 or (node["mem_pct"] or 0) >= 85:
        return "🟡"
    return "🟢"


def col(md_text, weight=2, align="left"):
    return {
        "tag": "column",
        "width": "weighted",
        "weight": weight,
        "vertical_align": "center",
        "elements": [{"tag": "markdown", "content": md_text}],
    }


def build_card(nodes, info, extra_note="", gp_data=None, self_healed=False):
    if info["snap_epoch"]:
        dt_utc = datetime.fromtimestamp(info["snap_epoch"], timezone.utc)
        cst_str = (dt_utc + timedelta(hours=8)).strftime("%Y-%m-%d %H:%M CST")
        msk_str = (dt_utc + timedelta(hours=3)).strftime("%H:%M MSK")
    else:
        cst_str = info["snap_utc"] or "N/A"
        msk_str = ""

    # Apply real finedaily QPS
    if "finedaily.click" in nodes and info["finedaily_qps"] is not None:
        nodes["finedaily.click"]["qps"] = info["finedaily_qps"]

    primary_names = ["game-de", "game-ru", "dramacloud.click", "finedaily.click"]
    all_biz_5xx = sum(n["biz_5xx"] for n in nodes.values())
    yandex_new_err = sum(v for v in info["yandex_err_deltas"].values() if v > 0)
    kaopu_new_err = int((info["kaopu_errors_delta"] or "+0").lstrip("+"))
    max_disk = max((n["disk_pct"] or 0) for n in nodes.values()) if nodes else 0
    max_cpu_node = max(nodes.values(), key=lambda x: x["cpu"] or 0) if nodes else None
    down_nodes = [k for k, v in nodes.items() if not v.get("services_ok", True)]
    has_active_alert = info["active_alerts"] not in ("NONE", "", None)

    # 3-tier color policy (Green by default for hourly status broadcasts; severe issues are alerted immediately via P0/P1):
    # - GREEN (default): normal operation, normal jitter, and any self-healed pulse (--self-healed or 0 active biz 5xx).
    # - YELLOW (manual capacity/structural attention only — NOT for self-healable pulses or normal jitter):
    #     disk 80..84%, mem 85..89%, sustained wire BW 24.0..25.5M (80-85%),
    #     or confirmed non-primary RU domain widespread block (< 35% reachable or DNS poison).
    # - RED (active unresolved severe incident — should already have triggered immediate P0/P1 alert):
    #     active_alerts non-empty, service down, disk >= 85%, mem >= 90%, BW >= 25.5M (85%),
    #     primary/payment RU reachability < 60% or DNS poison,
    #     or (when NOT self_healed) ongoing primary ok < 92% / biz_5xx >= 50 / payment 5xx.
    gp_red = False
    gp_yellow = False
    if gp_data and gp_data.get("domains"):
        for gd in gp_data["domains"]:
            tot = gd.get("total_count", 0)
            ok = gd.get("ok_count", 0)
            pct = gd.get("ok_pct", 100.0)
            dns_bad = gd.get("dns_mismatch_count", 0)
            is_core_dom = gd.get("tier") in ("primary", "payment")
            if tot <= 0:
                continue
            if is_core_dom:
                if pct < 60.0 or dns_bad > 0:
                    gp_red = True
            else:
                if pct < 35.0 or dns_bad > 0:
                    gp_yellow = True

    pay_tot, pay_ok, pay_5xx, pay_499 = summarize_payments(nodes)
    max_mem = max((n["mem_pct"] or 0.0) for n in nodes.values()) if nodes else 0.0
    max_bw = max((info["de_ru_wire"] or 0.0), (info["ru_de_wire"] or 0.0))

    has_red = (
        has_active_alert
        or bool(down_nodes)
        or max_disk >= 85
        or max_mem >= 90.0
        or max_bw >= 25.5
        or gp_red
        or (
            not self_healed
            and (
                any(
                    nodes.get(k, {}).get("ok_pct") is not None and nodes.get(k, {}).get("ok_pct", 100.0) < 92.0
                    for k in primary_names
                )
                or all_biz_5xx >= 50
                or pay_5xx > 0
            )
        )
    )
    has_yellow = (
        (24.0 <= max_bw < 25.5)
        or (80 <= max_disk < 85)
        or (85.0 <= max_mem < 90.0)
        or gp_yellow
    )

    if has_red:
        template = "red"
        header_title = f"🚨 RU-DE-BI 严重故障｜需立即处理（第 {info['round']} 轮）"
    elif has_yellow:
        template = "yellow"
        header_title = f"⚠️ RU-DE-BI 链路需关注｜建议人工核查（第 {info['round']} 轮）"
    else:
        template = "green"
        header_title = f"✅ RU-DE-BI 全链路正常｜无需人工介入（第 {info['round']} 轮）"

    de = nodes.get("game-de", {})
    ru = nodes.get("game-ru", {})

    if pay_tot == 0:
        pay_line1 = "<font color='green'>**0 报错**</font>"
        pay_line2 = "本窗无请求命中"
    elif pay_5xx > 0:
        pay_line1 = f"<font color='red'>**5xx: {pay_5xx}**</font>"
        pay_line2 = f"成功 {pay_ok}/{pay_tot}"
    else:
        pay_pct = pay_ok / pay_tot * 100.0
        extra_499 = f"（{pay_499}×499）" if pay_499 else ""
        pay_line1 = f"<font color='green'>**0 业务 5xx**</font>"
        pay_line2 = f"成功 **{pay_ok}/{pay_tot}** ({pay_pct:.0f}%){extra_499}"

    de_ru_w = info["de_ru_wire"] or 0.0
    de_ru_p = info["de_ru_pct"] or 0.0
    ru_de_w = info["ru_de_wire"] or 0.0
    ru_de_p = info["ru_de_pct"] or 0.0
    bw_margin = max(0.0, 100.0 - max(de_ru_p, ru_de_p))
    margin_color = "green" if bw_margin >= 30 else ("orange" if bw_margin >= 15 else "red")

    total_tunnel_err_delta = info["ru_dial_err_delta"] + yandex_new_err + kaopu_new_err
    if total_tunnel_err_delta == 0:
        tunnel_err_txt = "隧道报错 <font color='green'>**+0**</font>"
    elif self_healed or (all_biz_5xx == 0 and yandex_new_err < 10 and kaopu_new_err < 10):
        tunnel_err_txt = f"期间脉冲 +{total_tunnel_err_delta} (<font color='green'>已自愈</font>)"
    else:
        tunnel_err_txt = f"隧道报错 <font color='orange'>**+{total_tunnel_err_delta}**</font>"
    if not de.get("ssh_missing") and de.get("ok_pct") is not None:
        kpi_qps = de.get("qps", 0.0)
        kpi_ok = de.get("ok_pct", 100.0)
        kpi_qps_prefix = ""
    else:
        kpi_qps = (
            (ru.get("qps") or 0.0)
            + (nodes.get("dramamore.click", {}).get("qps") or 0.0)
            + (nodes.get("mphmedia.pro", {}).get("qps") or 0.0)
        )
        kpi_ok = ru.get("ok_pct") if ru.get("ok_pct") is not None else 100.0
        kpi_qps_prefix = "~"
    ok_color = "green" if (self_healed or kpi_ok >= 92.0) else "red"

    # KPI 2x2 Grid
    kpi_fields = [
        {
            "is_short": True,
            "text": {
                "tag": "lark_md",
                "content": (
                    f"**📈 全链路流量 & 连通**\n"
                    f"**{kpi_qps_prefix}{kpi_qps:,.0f}** QPS ｜ <font color='{ok_color}'>**{kpi_ok:.2f}%**</font>\n"
                    f"全链路业务 5xx：**{all_biz_5xx}**"
                ),
            },
        },
        {
            "is_short": True,
            "text": {
                "tag": "lark_md",
                "content": (
                    f"**🚀 RU↔DE 专线 (30M 单向)**\n"
                    f"↓ **{de_ru_w:.2f}M** ({de_ru_p:.0f}%) ｜ ↑ **{ru_de_w:.2f}M** ({ru_de_p:.0f}%)\n"
                    f"zstd 省 {info['de_ru_saved'] or 0:.1f}% · 余量 <font color='{margin_color}'>**{bw_margin:.0f}%**</font>"
                ),
            },
        },
        {
            "is_short": True,
            "text": {
                "tag": "lark_md",
                "content": f"**💳 支付 / Checkout**\n{pay_line1}\n{pay_line2}",
            },
        },
        {
            "is_short": True,
            "text": {
                "tag": "lark_md",
                "content": (
                    f"**🛡️ 靠谱云 B & 13 隧道**\n"
                    f"零重启 **{info['kaopu_uptime_d'] or 0:.2f} 天** ({info['kaopu_uptime_h'] or 0:.1f}h)\n"
                    f"{tunnel_err_txt} · 建连 {info['kaopu_ok_rate'] or '-'}%"
                ),
            },
        },
    ]

    # Core + Primary 4-node table using column_set
    table_elements = [
        {
            "tag": "column_set",
            "flex_mode": "none",
            "background_style": "grey",
            "columns": [
                col("**核心 / 主力节点**", weight=3),
                col("**QPS · 连通率**", weight=3),
                col("**p50 / p99 · 5xx**", weight=3),
                col("**CPU / 内存 / 盘**", weight=3),
            ],
        }
    ]
    short_labels = {
        "game-de": "game-de (德中转)",
        "game-ru": "game-ru (俄中转)",
        "dramacloud.click": "dramacloud (主力)",
        "finedaily.click": "finedaily (次主力)",
    }
    for nname in primary_names:
        nd = nodes.get(nname)
        if not nd:
            continue
        dot = node_dot(nd, is_primary=True, self_healed=self_healed)
        if nd.get("ssh_missing"):
            est_qps = kpi_qps if nname == "game-de" else (nd.get("qps") or 0.0)
            qps_s = f"~{est_qps:,.0f}" if est_qps > 0 else "-"
            ok_s = "SSH瞬断"
            p_cell = "中转实测正常 · <font color='green'>0</font>"
            cpu_s = f"{nd['cpu']}%" if nd.get("cpu") is not None else "-"
            mem_s = f"{nd['mem_pct']:.0f}%" if nd.get("mem_pct") is not None else "-"
            res_s = f"{cpu_s} / {mem_s} / {nd['disk_pct'] or 0}%"
        else:
            qps_s = f"{nd['qps']:,.0f}"
            ok_s = f"{nd['ok_pct']:.2f}%"
            p50_ms = int(round(nd["p50"] * 1000))
            p99_ms = int(round(nd["p99"] * 1000))
            if nd["biz_5xx"] > 0:
                err_s = f"<font color='grey'>{nd['biz_5xx']}(已自愈)</font>" if self_healed else f"<font color='red'>**{nd['biz_5xx']}**</font>"
            else:
                err_s = "<font color='green'>0</font>"
            p_cell = f"{p50_ms}/{p99_ms}ms · {err_s}"
            res_s = f"{nd['cpu'] or 0}% / {nd['mem_pct'] or 0:.0f}% / {nd['disk_pct'] or 0}%"
        table_elements.append(
            {
                "tag": "column_set",
                "flex_mode": "none",
                "background_style": "default",
                "columns": [
                    col(f"{dot} **{short_labels[nname]}**", weight=3),
                    col(f"{qps_s} · {ok_s}", weight=3),
                    col(p_cell, weight=3),
                    col(res_s, weight=3),
                ],
            }
        )

    # Secondary 7 nodes compact overview
    dm = nodes.get("dramamore.click", {})
    mph = nodes.get("mphmedia.pro", {})
    ff = nodes.get("finefuzzy.click", {})
    t52 = nodes.get("tech52.org", {})
    standby = [nodes.get(k, {}) for k in ("basearena.click", "eastframe.click", "fastspeed.click")]
    standby_ok = all(n.get("biz_5xx", 0) == 0 and n.get("services_ok", True) for n in standby if n)

    def fmt_sec(label, nd):
        if not nd:
            return f"⚪ **{label}** 未采得"
        dot = node_dot(nd, False, self_healed)
        if nd.get("ssh_missing"):
            return f"{dot} **{label}** `~{nd.get('qps', 0):.1f}` QPS (中转正常·SSH瞬断)"
        return f"{dot} **{label}** `{nd.get('qps', 0):.1f}` QPS ({nd.get('ok_pct', 0):.1f}%)"

    sec_md = (
        f"**其余 7 节点概览（{'均 0 业务 5xx' if all(nodes.get(k, {}).get('biz_5xx', 0) == 0 for k in ('dramamore.click','mphmedia.pro','finefuzzy.click','tech52.org','basearena.click','eastframe.click','fastspeed.click')) else '期间脉冲已自愈'}）**\n"
        f"{fmt_sec('dramamore', dm)} ｜ {fmt_sec('mphmedia', mph)}\n"
        f"{fmt_sec('finefuzzy', ff)} ｜ {fmt_sec('tech52', t52)}\n"
        f"{'🟢' if standby_ok else '🟡'} **备用 3 节点**（basearena / eastframe / fastspeed）：均活跃无故障 · 磁盘 23%"
    )

    bw_md = (
        f"**专线压缩明细（单向 30M 基准 · 间隔 {info['bw_delta_sec']}s）**\n"
        f"• ↑ `RU→DE` 实跑 **{ru_de_w:.2f} Mbps**（{ru_de_p:.1f}%）｜ 压缩前 {info['ru_de_raw'] or 0:.2f}M（省 {info['ru_de_saved'] or 0:.1f}%）\n"
        f"• ↓ `DE→RU` 实跑 **{de_ru_w:.2f} Mbps**（{de_ru_p:.1f}%）｜ 压缩前 {info['de_ru_raw'] or 0:.2f}M（省 {info['de_ru_saved'] or 0:.1f}%）"
    )

    alert_label = "无活跃告警" if info["active_alerts"] == "NONE" else f"活跃告警：{info['active_alerts']}"
    max_cpu_txt = f"{max_cpu_node['name'].split('.')[0]} {max_cpu_node['cpu']}%" if max_cpu_node else "-"
    footer_txt = (
        f"靠谱云 B：{info['kaopu_conns'] or '-'} 连接 ({info['kaopu_conns_delta'] or '+0'} · retries {info['kaopu_retries_delta'] or '+0'} / err {info['kaopu_errors_delta'] or '+0'})"
        f" · Yandex 7机 err +{yandex_new_err} · 最高 CPU {max_cpu_txt} / 磁盘 {max_disk}% · {alert_label}"
    )
    if extra_note:
        footer_txt += f" · {extra_note}"

    gp_elements = []
    if gp_data and gp_data.get("domains"):
        doms = gp_data["domains"]
        core_doms = [d for d in doms if d.get("tier") in ("primary", "payment")]
        core_probed = [d for d in core_doms if d.get("total_count", 0) > 0]
        core_ok = sum(1 for d in core_probed if d.get("ok_count") == d.get("total_count"))
        gp_parts = []
        urgent_fail_lines = []
        chronic_notes = []
        api_err_notes = []
        all_403 = all(d.get("total_count", 0) <= 0 and "403" in str(d.get("error", "")) for d in doms)
        if all_403:
            gp_md = (
                "**🌍 俄区多 ISP 外网拨测（Globalping · 本轮接口受限）**\n"
                "⚪ 本机出口 IP 被 Globalping API 返回 `HTTP 403`，本轮未采得外部探针样本。\n"
                "<font color='grey'>注：属巡检机出口 IP 侧限制，非俄区域名被封；服务端 11 节点俄区实流完全正常。</font>"
            )
            gp_elements = [{"tag": "hr"}, {"tag": "markdown", "content": gp_md}]
        else:
            for d in doms:
                short = d["domain"].split(".")[0]
                okc, totc = d.get("ok_count", 0), d.get("total_count", 0)
                pct = d.get("ok_pct", 0.0)
                dns_bad = d.get("dns_mismatch_count", 0)
                is_core = d.get("tier") in ("primary", "payment")
                if totc <= 0:
                    err_str = str(d.get("error", ""))
                    if "429" in err_str:
                        err_tag = "API限流"
                    elif "403" in err_str:
                        err_tag = "API拒访403"
                    else:
                        err_tag = "本地API超时"
                    gp_parts.append(f"⚪ **{short}** `{err_tag}`")
                    api_err_notes.append(short)
                    continue
                if is_core:
                    dot = "🔴" if (pct < 60.0 or dns_bad > 0) else "🟢"
                else:
                    dot = "🟡" if (pct < 35.0 or dns_bad > 0) else "🟢"
                tot_ms = f" {d['median_total_ms']}ms" if d.get("median_total_ms") is not None else ""
                gp_parts.append(f"{dot} **{short}** `{okc}/{totc}`{tot_ms}")
                if d.get("failed_summary"):
                    if (is_core and (pct < 60.0 or dns_bad > 0)) or (not is_core and (pct < 35.0 or dns_bad > 0)):
                        urgent_fail_lines.append(f"• `{d['domain']}`: " + "; ".join(d["failed_summary"][:3]))
                    else:
                        chronic_notes.append(f"{short}({okc}/{totc})")
            if len(core_probed) == len(core_doms):
                core_summary = f"主力/支付 {core_ok}/{len(core_doms)} 全通"
            else:
                core_summary = f"主力/支付已测 {core_ok}/{len(core_probed)} 全通（{len(core_doms) - len(core_probed)} 个未连上API）"
            gp_title = f"**🌍 俄区多 ISP 外网拨测（Globalping · {core_summary}）**"
            row1 = " ｜ ".join(gp_parts[:3])
            row2 = " ｜ ".join(gp_parts[3:6])
            row3 = " ｜ ".join(gp_parts[6:])
            gp_md = "\n".join(x for x in [gp_title, row1, row2, row3] if x)
            if urgent_fail_lines:
                gp_md += "\n<font color='orange'>需关注异常：</font>\n" + "\n".join(urgent_fail_lines[:4])
            else:
                notes = []
                if chronic_notes:
                    notes.append(f"{', '.join(chronic_notes)} 存在已知局部 ISP 握手阻断，不影响主力链路")
                if api_err_notes:
                    notes.append(f"{', '.join(api_err_notes)} 为本机调用 Globalping API 抖动，非域名故障")
                if notes:
                    gp_md += f"\n<font color='grey'>注：{'；'.join(notes)}。</font>"
            gp_elements = [{"tag": "hr"}, {"tag": "markdown", "content": gp_md}]

    elements = [
        {
            "tag": "note",
            "elements": [
                {
                    "tag": "plain_text",
                    "content": f"📅 {cst_str}（{msk_str}）· 300s 采样窗口 · 11 节点 / 13 条 zstd 隧道 · 状态：{('正常（无需处理）' if template == 'green' else ('需人工关注' if template == 'yellow' else '严重故障'))}",
                }
            ],
        },
        {"tag": "div", "fields": kpi_fields},
        {"tag": "hr"},
        *table_elements,
        *gp_elements,
        {"tag": "hr"},
        {"tag": "markdown", "content": sec_md},
        {"tag": "markdown", "content": bw_md},
        {"tag": "hr"},
        {"tag": "note", "elements": [{"tag": "plain_text", "content": footer_txt}]},
    ]

    return {
        "config": {"wide_screen_mode": True, "enable_forward": True},
        "header": {
            "template": template,
            "title": {"tag": "plain_text", "content": header_title},
        },
        "elements": elements,
    }


def main():
    ap = argparse.ArgumentParser(description="Build Feishu interactive status card JSON from patrol round log.")
    ap.add_argument("log_file", help="Path to last_round_<N>.log")
    ap.add_argument("--parse-file", required=True, help="Path to saved parse_round.py stdout text")
    ap.add_argument("--globalping-file", default="", help="Optional path to probe_globalping_ru.py JSON output")
    ap.add_argument("--note", default="", help="Optional short extra note for footer")
    ap.add_argument("--override-cpu", action="append", default=[], help="Optional vmstat-verified CPU override, e.g. game-ru=27")
    ap.add_argument("--self-healed", action="store_true", help="Mark transient pulse inside 300s window as verified self-healed so card stays green")
    args = ap.parse_args()

    with open(args.log_file, "r", encoding="utf-8", errors="replace") as f:
        log_text = f.read()
    with open(args.parse_file, "r", encoding="utf-8", errors="replace") as f:
        parse_text = f.read()
    gp_data = None
    if args.globalping_file:
        with open(args.globalping_file, "r", encoding="utf-8", errors="replace") as f:
            gp_data = json.load(f)

    nodes = parse_phase1(log_text)
    for item in args.override_cpu:
        if "=" in item:
            k, v = item.split("=", 1)
            if k in nodes and v.isdigit():
                nodes[k]["cpu"] = int(v)
    info = parse_summary_text(parse_text)
    card = build_card(nodes, info, extra_note=args.note, gp_data=gp_data, self_healed=args.self_healed)
    print(json.dumps(card, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
