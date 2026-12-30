#!/usr/bin/env python3
"""Send major-incident alerts and recovery notifications to the Feishu custom bot webhook.

Webhook lookup order (never printed in stdout/stderr/logs):
  1. $FEISHU_WEBHOOK_URL env var
  2. <task_dir>/config/feishu_webhook
  3. ~/.config/ru-de-bi-monitor/feishu_webhook
Optional signing secret:
  $FEISHU_SIGN_SECRET or <task_dir>/config/feishu_secret
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TASK_DIR = os.path.dirname(SCRIPT_DIR)
WEBHOOK_CANDIDATES = (
    os.path.join(TASK_DIR, "config", "feishu_webhook"),
    os.path.expanduser("~/.config/ru-de-bi-monitor/feishu_webhook"),
)
SECRET_CANDIDATES = (
    os.path.join(TASK_DIR, "config", "feishu_secret"),
    os.path.expanduser("~/.config/ru-de-bi-monitor/feishu_secret"),
)
DEDUPE_STATE_FILE = os.path.join(TASK_DIR, "state", "feishu_dedupe_state.json")
PATROL_STATE_FILE = os.path.join(TASK_DIR, "state", "patrol_state.json")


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


def atomic_write_json(path, data):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def main():
    ap = argparse.ArgumentParser(description="Send RU-DE-BI relay alerts or rich status cards to Feishu.")
    ap.add_argument("--title", default="", help="Short title (without prefix; required unless --card-json)")
    ap.add_argument("--body", default="", help="Multi-line markdown/text details (required unless --card-json)")
    ap.add_argument("--card-json", default="", help="Path to Feishu interactive card JSON file, or '-' for stdin")
    ap.add_argument("--level", default="P0", choices=["P0", "P1", "RESOLVED", "STATUS"])
    ap.add_argument("--dedupe-key", default="", help="Optional dedupe/closure key (e.g. game-de-5xx, hourly-status)")
    ap.add_argument("--cooldown-sec", type=int, default=1800, help="Cooldown seconds for repeated sends with same dedupe-key")
    ap.add_argument("--force", action="store_true", help="Bypass cooldown check (use only when explicitly requested)")
    args = ap.parse_args()

    if not args.card_json and (not args.title or not args.body):
        ap.error("Provide either --card-json or both --title and --body")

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
    dedupe_state = {}
    if args.dedupe_key and os.path.exists(DEDUPE_STATE_FILE):
        try:
            with open(DEDUPE_STATE_FILE, "r", encoding="utf-8") as f:
                dedupe_state = json.load(f)
        except Exception:
            dedupe_state = {}
        if args.level != "RESOLVED" and not args.force:
            last = int(dedupe_state.get(args.dedupe_key, 0))
            if now - last < args.cooldown_sec:
                print(f"FEISHU_SKIPPED_COOLDOWN ({now - last}s < {args.cooldown_sec}s)")
                return

    if args.card_json:
        if args.card_json == "-":
            card = json.load(sys.stdin)
        else:
            with open(args.card_json, "r", encoding="utf-8") as f:
                card = json.load(f)
        payload = {
            "msg_type": "interactive",
            "card": card,
        }
        alert_title = args.title or card.get("header", {}).get("title", {}).get("content", args.level)
    else:
        style = {
            "P0": ("red", "🚨 严重告警｜RU-DE-BI 中转链路"),
            "P1": ("orange", "⚠️ 重要告警｜RU-DE-BI 中转链路"),
            "RESOLVED": ("green", "✅ 已恢复｜RU-DE-BI 中转链路"),
            "STATUS": ("green", "📊 状态播报｜RU-DE-BI 中转链路"),
        }[args.level]
        card = {
            "config": {"wide_screen_mode": True, "enable_forward": True},
            "header": {
                "template": style[0],
                "title": {"tag": "plain_text", "content": f"{style[1]} · {args.title}"},
            },
            "elements": [
                {"tag": "markdown", "content": args.body},
            ],
        }
        payload = {
            "msg_type": "interactive",
            "card": card,
        }
        alert_title = args.title
    if secret:
        ts = str(now)
        payload["timestamp"] = ts
        payload["sign"] = gen_sign(ts, secret)

    req = urllib.request.Request(
        webhook,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        resp = json.loads(r.read().decode("utf-8", "replace"))
    code = resp.get("code", resp.get("StatusCode", -1))
    if code != 0:
        print(f"FEISHU_SEND_FAILED: code={code} msg={resp.get('msg') or resp.get('StatusMessage')}", file=sys.stderr)
        sys.exit(1)

    if args.dedupe_key:
        if args.level == "RESOLVED":
            dedupe_state.pop(args.dedupe_key, None)
        else:
            if args.dedupe_key.startswith("hourly-status-"):
                for k in list(dedupe_state.keys()):
                    if k.startswith("hourly-status-") or k == "hourly-status":
                        dedupe_state.pop(k, None)
            dedupe_state[args.dedupe_key] = now
        atomic_write_json(DEDUPE_STATE_FILE, dedupe_state)

        if args.level != "STATUS" and os.path.exists(PATROL_STATE_FILE):
            try:
                with open(PATROL_STATE_FILE, "r", encoding="utf-8") as f:
                    pstate = json.load(f)
                alerts = pstate.setdefault("active_alerts", {})
                if args.level == "RESOLVED":
                    alerts.pop(args.dedupe_key, None)
                else:
                    alerts[args.dedupe_key] = {
                        "level": args.level,
                        "title": alert_title,
                        "sent_epoch": now,
                        "sent_utc": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(now)),
                    }
                atomic_write_json(PATROL_STATE_FILE, pstate)
            except Exception:
                pass

    src_label = "env" if src == "env" else os.path.basename(src)
    print(f"FEISHU_SENT_OK (level={args.level} source={src_label})")


if __name__ == "__main__":
    main()
