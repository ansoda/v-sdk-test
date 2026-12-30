#!/usr/bin/env python3
"""Send structured major-incident alerts and recovery notifications to a Feishu custom bot webhook.

Features:
  - Default Feishu Interactive Card JSON 2.0 (colored header + KPI column_set + native table + markdown + hr)
  - Auto-parses GFM Markdown tables inside --body into native Feishu Card 2.0 table components
  - Supports repeatable --kv "Key=Value" KPI badges, --subtitle, and explicit --table-json
  - Automatic graceful fallback: Card 2.0 -> Classic Card 1.0 -> plain text (never silently drops P0)
  - Built-in --dry-run for local payload inspection without sending to Feishu

Webhook lookup order (never printed in stdout/logs):
  1. $FEISHU_WEBHOOK_URL env var
  2. <task_dir>/config/feishu_webhook
  3. ~/.config/kaopu-60-monitor/feishu_webhook
  4. ~/.config/ru-de-bi-monitor/feishu_webhook
Optional signing secret: $FEISHU_SIGN_SECRET or <task_dir>/config/feishu_secret or ~/.config/kaopu-60-monitor/feishu_secret
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TASK_DIR = os.path.dirname(SCRIPT_DIR)
WEBHOOK_CANDIDATES = (
    os.path.join(TASK_DIR, "config", "feishu_webhook"),
    os.path.expanduser("~/.config/kaopu-60-monitor/feishu_webhook"),
    os.path.expanduser("~/.config/ru-de-bi-monitor/feishu_webhook"),
)
SECRET_CANDIDATES = (
    os.path.join(TASK_DIR, "config", "feishu_secret"),
    os.path.expanduser("~/.config/kaopu-60-monitor/feishu_secret"),
)
STATE_FILE = os.path.join(TASK_DIR, "state", "feishu_dedupe_state.json")

LEVEL_META = {
    "P0": {"icon": "🔴", "tag": "P0 严重告警", "template": "red", "tag_color": "red"},
    "P1": {"icon": "🟠", "tag": "P1 重要告警", "template": "orange", "tag_color": "orange"},
    "WARN": {"icon": "🟡", "tag": "需关注", "template": "yellow", "tag_color": "yellow"},
    "RESOLVED": {"icon": "🟢", "tag": "已恢复", "template": "green", "tag_color": "green"},
    "OK": {"icon": "🟢", "tag": "全网健康", "template": "green", "tag_color": "green"},
    "INFO": {"icon": "📊", "tag": "整点播报", "template": "blue", "tag_color": "blue"},
}

TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$")


def read_single_line(path):
    if not os.path.exists(path):
        return ""
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip()


def resolve_webhook():
    env_url = os.environ.get("FEISHU_WEBHOOK_URL", "").strip()
    if env_url:
        return env_url, "env"
    for p in WEBHOOK_CANDIDATES:
        u = read_single_line(p)
        if u:
            return u, p
    return "", ""


def gen_sign(timestamp, secret):
    string_to_sign = f"{timestamp}\n{secret}"
    hmac_code = hmac.new(string_to_sign.encode("utf-8"), digestmod=hashlib.sha256).digest()
    return base64.b64encode(hmac_code).decode("utf-8")


def split_md_row(line):
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def align_from_sep(cell):
    c = cell.strip()
    if c.startswith(":") and c.endswith(":"):
        return "center"
    if c.endswith(":"):
        return "right"
    return "left"


def make_feishu_table(headers, rows_cells, alignments=None, table_idx=1):
    columns = []
    for i, h in enumerate(headers):
        col = {
            "name": f"c{i}",
            "display_name": h or f"列{i+1}",
            "data_type": "lark_md",
            "width": "auto",
            "horizontal_align": (alignments[i] if alignments and i < len(alignments) else "left"),
        }
        columns.append(col)
    rows = []
    for rc in rows_cells:
        row_obj = {}
        for i in range(len(headers)):
            row_obj[f"c{i}"] = rc[i] if i < len(rc) else ""
        rows.append(row_obj)
    return {
        "tag": "table",
        "element_id": f"tbl_{table_idx}",
        "page_size": max(1, min(len(rows), 10)),
        "row_height": "middle",
        "freeze_first_column": True,
        "header_style": {
            "text_align": "left",
            "text_size": "normal",
            "background_style": "grey",
            "bold": True,
        },
        "columns": columns,
        "rows": rows,
    }


def parse_body_to_v2_elements(body_text, table_start_idx=1, max_tables=5):
    """Parse markdown text into ordered Card 2.0 elements (markdown / hr / native table)."""
    lines = body_text.splitlines()
    elements = []
    md_buf = []
    tbl_count = 0
    i = 0

    def flush_md():
        if md_buf:
            chunk = "\n".join(md_buf).strip()
            if chunk:
                elements.append({"tag": "markdown", "content": chunk})
            md_buf.clear()

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if stripped in ("---", "***", "___"):
            flush_md()
            elements.append({"tag": "hr"})
            i += 1
            continue

        # Detect GFM markdown table: header line + separator line + >=1 data row
        if (
            "|" in line
            and i + 1 < len(lines)
            and TABLE_SEP_RE.match(lines[i + 1])
            and tbl_count < max_tables
        ):
            headers = split_md_row(line)
            seps = split_md_row(lines[i + 1])
            alignments = [align_from_sep(s) for s in seps]
            j = i + 2
            data_rows = []
            while j < len(lines) and "|" in lines[j] and lines[j].strip():
                data_rows.append(split_md_row(lines[j]))
                j += 1
            if headers and data_rows:
                flush_md()
                tbl_count += 1
                elements.append(
                    make_feishu_table(headers, data_rows, alignments, table_idx=table_start_idx + tbl_count - 1)
                )
                i = j
                continue

        md_buf.append(line)
        i += 1

    flush_md()
    return elements, tbl_count


def build_kv_column_sets(kv_pairs):
    """Render KEY=VALUE (or KEY=Main;;Sub) pairs as 2-column grey KPI column_set rows."""
    if not kv_pairs:
        return []
    elements = []
    for idx in range(0, len(kv_pairs), 2):
        chunk = kv_pairs[idx : idx + 2]
        cols = []
        for k, v in chunk:
            if ";;" in v:
                main_v, sub_v = [x.strip() for x in v.split(";;", 1)]
                content = f"<font color='grey'>{k}</font>\n{main_v}\n<font color='grey'>{sub_v}</font>"
            else:
                content = f"<font color='grey'>{k}</font>\n**{v}**"
            cols.append(
                {
                    "tag": "column",
                    "width": "weighted",
                    "weight": 1,
                    "vertical_align": "top",
                    "elements": [
                        {"tag": "markdown", "content": content}
                    ],
                }
            )
        if len(cols) == 1:
            cols.append(
                {
                    "tag": "column",
                    "width": "weighted",
                    "weight": 1,
                    "vertical_align": "top",
                    "elements": [{"tag": "markdown", "content": " "}],
                }
            )
        elements.append(
            {
                "tag": "column_set",
                "flex_mode": "bisect",
                "background_style": "grey",
                "horizontal_spacing": "small",
                "columns": cols,
            }
        )
    return elements


def build_explicit_tables(table_specs, start_idx=1, max_tables=5):
    elements = []
    count = 0
    for spec in table_specs:
        if count >= max_tables:
            break
        title = spec.get("title", "").strip()
        headers = spec.get("headers") or []
        rows = spec.get("rows") or []
        alignments = spec.get("alignments")
        if not headers or not rows:
            continue
        if title:
            elements.append({"tag": "markdown", "content": f"**{title}**"})
        count += 1
        elements.append(make_feishu_table(headers, rows, alignments, table_idx=start_idx + count - 1))
    return elements, count


def build_card_v2_payload(level, title, subtitle, kv_pairs, body, table_specs, header_tag="", no_level_prefix=False, footer=""):
    meta = LEVEL_META[level]
    full_title = title if no_level_prefix else f"{meta['icon']} [{meta['tag']}] {title}"
    header = {
        "title": {"tag": "plain_text", "content": full_title},
        "template": meta["template"],
    }
    if subtitle:
        header["subtitle"] = {"tag": "plain_text", "content": subtitle}
    if header_tag:
        header["text_tag_list"] = [
            {
                "tag": "text_tag",
                "text": {"tag": "plain_text", "content": header_tag},
                "color": meta.get("tag_color", "neutral"),
            }
        ]

    elements = []
    kv_els = build_kv_column_sets(kv_pairs)
    if kv_els:
        elements.extend(kv_els)
        elements.append({"tag": "hr"})

    tbl_used = 0
    if table_specs:
        t_els, t_cnt = build_explicit_tables(table_specs, start_idx=1, max_tables=5)
        elements.extend(t_els)
        tbl_used += t_cnt
        if body.strip():
            elements.append({"tag": "hr"})

    if body.strip():
        b_els, _ = parse_body_to_v2_elements(body, table_start_idx=tbl_used + 1, max_tables=max(0, 5 - tbl_used))
        elements.extend(b_els)

    if footer:
        elements.append({"tag": "hr"})
        elements.append({"tag": "markdown", "content": f"<font color='grey'>{footer}</font>"})

    return {
        "msg_type": "interactive",
        "card": {
            "schema": "2.0",
            "config": {"wide_screen_mode": True},
            "header": header,
            "body": {"elements": elements},
        },
    }


def build_card_v1_payload(level, title, subtitle, kv_pairs, body, table_specs):
    """Fallback Classic Card 1.0 payload."""
    meta = LEVEL_META[level]
    elements = []
    if subtitle:
        elements.append({"tag": "markdown", "content": f"*{subtitle}*"})
    if kv_pairs:
        fields = [
            {"is_short": True, "text": {"tag": "lark_md", "content": f"**{k}**\n{v}"}}
            for k, v in kv_pairs
        ]
        elements.append({"tag": "div", "fields": fields})
        elements.append({"tag": "hr"})
    for spec in table_specs or []:
        t_title = spec.get("title", "").strip()
        headers = spec.get("headers") or []
        rows = spec.get("rows") or []
        if headers and rows:
            lines = [f"**{t_title}**"] if t_title else []
            for r in rows:
                pairs = [f"{h}: {r[i] if i < len(r) else ''}" for i, h in enumerate(headers)]
                lines.append("• " + " | ".join(pairs))
            elements.append({"tag": "markdown", "content": "\n".join(lines)})
            elements.append({"tag": "hr"})
    if body.strip():
        elements.append({"tag": "markdown", "content": body.strip()})

    return {
        "msg_type": "interactive",
        "card": {
            "config": {"wide_screen_mode": True},
            "header": {
                "title": {"tag": "plain_text", "content": f"{meta['icon']} [{meta['tag']}] {title}"},
                "template": meta["template"],
            },
            "elements": elements,
        },
    }


def build_text_payload(level, title, subtitle, kv_pairs, body, table_specs):
    meta = LEVEL_META[level]
    lines = [f"{meta['icon']}【{meta['tag']}｜节点巡检】{title}"]
    if subtitle:
        lines.append(subtitle)
    for k, v in kv_pairs or []:
        lines.append(f"- {k}：{v}")
    for spec in table_specs or []:
        t_title = spec.get("title", "").strip()
        if t_title:
            lines.append(f"\n[{t_title}]")
        headers = spec.get("headers") or []
        for r in spec.get("rows") or []:
            lines.append("  " + " | ".join(f"{h}={r[i] if i < len(r) else ''}" for i, h in enumerate(headers)))
    if body.strip():
        lines.append(body.strip())
    return {"msg_type": "text", "content": {"text": "\n".join(lines)}}


def post_payload(webhook, payload, secret, now):
    body = dict(payload)
    if secret:
        ts = str(now)
        body["timestamp"] = ts
        body["sign"] = gen_sign(ts, secret)
    req = urllib.request.Request(
        webhook,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        resp = json.loads(r.read().decode("utf-8", "replace"))
    code = resp.get("code", resp.get("StatusCode", -1))
    msg = resp.get("msg") or resp.get("StatusMessage") or ""
    return code, msg


def parse_kvs(raw_kvs):
    out = []
    for item in raw_kvs or []:
        if "=" in item:
            k, v = item.split("=", 1)
            out.append((k.strip(), v.strip()))
        else:
            out.append(("信息", item.strip()))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--title", required=True)
    ap.add_argument("--subtitle", default="")
    ap.add_argument("--body", default="")
    ap.add_argument("--kv", action="append", default=[], help="Repeatable KEY=VALUE KPI badge")
    ap.add_argument("--table-json", default="", help="Optional JSON array of {title, headers, rows, alignments}")
    ap.add_argument("--level", default="P1", choices=["P0", "P1", "WARN", "RESOLVED", "OK", "INFO"])
    ap.add_argument("--header-tag", default="", help="Optional Card 2.0 header pill tag")
    ap.add_argument("--no-level-prefix", action="store_true", help="Do not prepend [LEVEL] prefix to Card 2.0 title")
    ap.add_argument("--footer", default="", help="Optional grey footer note at bottom of Card 2.0")
    ap.add_argument("--format", default="card", choices=["card", "text"])
    ap.add_argument("--dedupe-key", default="")
    ap.add_argument("--cooldown-sec", type=int, default=1800)
    ap.add_argument("--dry-run", action="store_true", help="Print generated payload JSON locally without POSTing")
    args = ap.parse_args()

    kv_pairs = parse_kvs(args.kv)
    table_specs = []
    if args.table_json:
        table_specs = json.loads(args.table_json)

    if args.format == "text":
        candidates = [("text", build_text_payload(args.level, args.title, args.subtitle, kv_pairs, args.body, table_specs))]
    else:
        candidates = [
            (
                "card_v2",
                build_card_v2_payload(
                    args.level,
                    args.title,
                    args.subtitle,
                    kv_pairs,
                    args.body,
                    table_specs,
                    header_tag=args.header_tag,
                    no_level_prefix=args.no_level_prefix,
                    footer=args.footer,
                ),
            ),
            ("card_v1", build_card_v1_payload(args.level, args.title, args.subtitle, kv_pairs, args.body, table_specs)),
            ("text", build_text_payload(args.level, args.title, args.subtitle, kv_pairs, args.body, table_specs)),
        ]

    if args.dry_run:
        print(json.dumps(candidates[0][1], ensure_ascii=False, indent=2))
        return

    webhook, src = resolve_webhook()
    secret = os.environ.get("FEISHU_SIGN_SECRET", "").strip()
    if not secret:
        for sp in SECRET_CANDIDATES:
            secret = read_single_line(sp)
            if secret:
                break
    if not webhook:
        print("FEISHU_NOT_CONFIGURED", file=sys.stderr)
        sys.exit(2)

    now = int(time.time())
    state = {}
    if args.dedupe_key and os.path.exists(STATE_FILE):
        try:
            state = json.load(open(STATE_FILE, encoding="utf-8"))
        except Exception:
            state = {}
        if args.level != "RESOLVED":
            last = int(state.get(args.dedupe_key, 0))
            if now - last < args.cooldown_sec:
                print(f"FEISHU_SKIPPED_COOLDOWN ({now - last}s < {args.cooldown_sec}s)")
                return

    last_err = ""
    sent_mode = ""
    for mode, payload in candidates:
        try:
            code, msg = post_payload(webhook, payload, secret, now)
            if code == 0:
                sent_mode = mode
                break
            last_err = f"{mode}: code={code} msg={msg}"
        except Exception as e:
            last_err = f"{mode}: {e}"

    if not sent_mode:
        print(f"FEISHU_SEND_FAILED: {last_err}", file=sys.stderr)
        sys.exit(1)

    if args.dedupe_key:
        os.makedirs(os.path.dirname(STATE_FILE), mode=0o700, exist_ok=True)
        if args.level == "RESOLVED":
            state.pop(args.dedupe_key, None)
        else:
            state[args.dedupe_key] = now
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
    print(f"FEISHU_SENT_OK (mode={sent_mode}, source={os.path.basename(src) if src != 'env' else 'env'})")


if __name__ == "__main__":
    main()
