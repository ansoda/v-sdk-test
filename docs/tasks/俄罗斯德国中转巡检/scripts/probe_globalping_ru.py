#!/usr/bin/env python3
"""Probe all 9 RU->DE->BI entry domains from Russian eyeball (consumer/ISP) networks
via Globalping API to detect TSPU SNI/IP/DNS blocking and eliminate server-side
survivorship bias.

Token lookup order (never printed in stdout/stderr/logs):
  1. $GLOBALPING_TOKEN env var
  2. <task_dir>/config/globalping_token
"""
import argparse
import concurrent.futures
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TASK_DIR = os.path.dirname(SCRIPT_DIR)
TOKEN_FILE = os.path.join(TASK_DIR, "config", "globalping_token")
API_BASE = "https://api.globalping.io/v1"
USER_AGENT = "ru-de-bi-monitor/1.0"

# All 9 production entry domains with their expected IPv4 and role tier
DOMAINS = [
    {"domain": "dramacloud.click", "expected_ip": "51.250.0.119", "tier": "primary", "group": "Yandex"},
    {"domain": "finedaily.click",  "expected_ip": "84.201.131.190", "tier": "primary", "group": "Yandex"},
    {"domain": "tech52.org",       "expected_ip": "89.169.134.109", "tier": "payment", "group": "Yandex"},
    {"domain": "finefuzzy.click",  "expected_ip": "84.201.172.157", "tier": "secondary", "group": "Yandex"},
    {"domain": "dramamore.click",  "expected_ip": "204.3.213.143", "tier": "kaopu", "group": "Kaopu"},
    {"domain": "mphmedia.pro",     "expected_ip": "204.3.213.107", "tier": "kaopu", "group": "Kaopu"},
    {"domain": "basearena.click",  "expected_ip": "89.169.145.64", "tier": "standby", "group": "Yandex"},
    {"domain": "eastframe.click",  "expected_ip": "51.250.10.246", "tier": "standby", "group": "Yandex"},
    {"domain": "fastspeed.click",  "expected_ip": "89.169.133.78", "tier": "standby", "group": "Yandex"},
]

# Preferred major Russian consumer/eyeball ASNs (TSPU is enforced here)
PREFERRED_RU_ASNS = [
    12389,  # Rostelecom
    8359,   # MTS
    3216,   # Vimpelcom / Beeline
    25513,  # MGTS (Moscow)
    51570,  # ER-Telecom (SPb)
    41754,  # ER-Telecom (Penza)
    41733,  # ER-Telecom (SPb)
    24955,  # Ufanet
    35807,  # SkyNET (SPb)
    42610,  # National Cable Networks (Moscow)
]


def load_token():
    tok = os.environ.get("GLOBALPING_TOKEN", "").strip()
    if tok:
        return tok
    if os.path.exists(TOKEN_FILE):
        with open(TOKEN_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()
    return ""


def api_request(method, path, token, payload=None, timeout=15, retries=3):
    headers = {
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    last_err = None
    for attempt in range(retries):
        req = urllib.request.Request(f"{API_BASE}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8", "replace")), dict(r.headers)
        except urllib.error.HTTPError as e:
            if e.code >= 500 and attempt + 1 < retries:
                last_err = e
                time.sleep(0.8 * (attempt + 1))
                continue
            raise
        except Exception as e:
            last_err = e
            if attempt + 1 < retries:
                time.sleep(0.8 * (attempt + 1))
                continue
            raise
    raise last_err


def select_ru_eyeball_locations(token, probe_count):
    """Query /v1/probes (free) to pick diverse online Russian eyeball ISPs."""
    try:
        probes, _ = api_request("GET", "/probes", token, timeout=15)
    except Exception:
        return [{"country": "RU", "tags": ["eyeball-network"], "limit": probe_count}]

    online_eyeball_asns = set()
    for p in probes:
        loc = p.get("location", {})
        tags = p.get("tags", [])
        if loc.get("country") == "RU" and "eyeball-network" in tags:
            asn = loc.get("asn")
            if asn:
                online_eyeball_asns.add(int(asn))

    locations = []
    used = 0
    for asn in PREFERRED_RU_ASNS:
        if used >= probe_count:
            break
        if asn in online_eyeball_asns:
            locations.append({"country": "RU", "asn": asn, "tags": ["eyeball-network"], "limit": 1})
            used += 1

    if used < probe_count:
        locations.append({"country": "RU", "tags": ["eyeball-network"], "limit": probe_count - used})
    return locations


def classify_probe(item, expected_ip):
    probe = item.get("probe", {})
    rr = item.get("result", {})
    st = rr.get("status", "unknown")
    resolved = rr.get("resolvedAddress") or ""
    tls = rr.get("tls") or {}
    tls_ok = bool(tls.get("authorized"))
    code = rr.get("statusCode")
    timings = rr.get("timings") or {}
    raw = (rr.get("rawOutput") or "").strip()

    reason = "OK"
    ok = False
    if st == "finished":
        if resolved and expected_ip and resolved != expected_ip:
            reason = f"DNS_MISMATCH({resolved}!={expected_ip})"
        elif not tls_ok:
            reason = f"TLS_UNTRUSTED({tls.get('error', 'unauth')})"
        elif code is None:
            reason = "NO_HTTP_STATUS"
        elif code == 451:
            reason = "HTTP_451_BLOCKED"
        else:
            # Note: GET / returns 502 from BI on all 9 healthy domains, proving full chain reachability
            ok = True
    else:
        low = raw.lower()
        if "enotfound" in low or "eai_again" in low or "dns" in low:
            reason = "DNS_FAIL"
        elif "tls" in low or "ssl" in low or "cert" in low:
            reason = "TLS_FAIL"
        elif "timed out" in low or "timeout" in low or "etimedout" in low:
            reason = "TIMEOUT_BLACKHOLE"
        elif "econnreset" in low or "reset" in low or "hang up" in low:
            reason = "TCP_RST"
        elif "econnrefused" in low:
            reason = "CONN_REFUSED"
        else:
            reason = f"FAIL({st})"

    return {
        "ok": ok,
        "reason": reason,
        "city": probe.get("city", "?"),
        "asn": probe.get("asn"),
        "network": probe.get("network", "?"),
        "tags": probe.get("tags", []),
        "resolved_ip": resolved,
        "status_code": code,
        "tls_ok": tls_ok,
        "dns_ms": timings.get("dns"),
        "tcp_ms": timings.get("tcp"),
        "tls_ms": timings.get("tls"),
        "ttfb_ms": timings.get("firstByte"),
        "total_ms": timings.get("total"),
        "raw_err": raw[:180] if not ok else "",
    }


def probe_one_domain(entry, locations, token):
    domain = entry["domain"]
    expected_ip = entry["expected_ip"]
    payload = {
        "type": "http",
        "target": domain,
        "locations": locations,
        "measurementOptions": {
            "protocol": "HTTPS",
            "port": 443,
            "request": {"method": "GET", "path": "/"},
        },
    }
    try:
        created, _ = api_request("POST", "/measurements", token, payload=payload, timeout=20)
    except urllib.error.HTTPError as e:
        if e.code == 422:
            # Fallback if a specific ASN went offline mid-flight
            payload["locations"] = [{"country": "RU", "tags": ["eyeball-network"], "limit": sum(x.get("limit", 1) for x in locations)}]
            created, _ = api_request("POST", "/measurements", token, payload=payload, timeout=20)
        else:
            return {
                "domain": domain,
                "expected_ip": expected_ip,
                "tier": entry["tier"],
                "group": entry["group"],
                "error": f"HTTP_{e.code}",
                "probes": [],
                "ok_count": 0,
                "total_count": 0,
                "ok_pct": 0.0,
            }
    except Exception as e:
        return {
            "domain": domain,
            "expected_ip": expected_ip,
            "tier": entry["tier"],
            "group": entry["group"],
            "error": str(e),
            "probes": [],
            "ok_count": 0,
            "total_count": 0,
            "ok_pct": 0.0,
        }

    mid = created["id"]
    res = None
    for _ in range(25):
        time.sleep(1.2)
        try:
            res, _ = api_request("GET", f"/measurements/{mid}", token, timeout=15)
        except Exception:
            continue
        if res.get("status") != "in-progress":
            break

    if not res:
        return {
            "domain": domain,
            "expected_ip": expected_ip,
            "tier": entry["tier"],
            "group": entry["group"],
            "measurement_id": mid,
            "error": "POLL_TIMEOUT",
            "probes": [],
            "ok_count": 0,
            "total_count": 0,
            "ok_pct": 0.0,
        }

    probes_out = [classify_probe(it, expected_ip) for it in res.get("results", [])]
    ok_cnt = sum(1 for p in probes_out if p["ok"])
    tot_cnt = len(probes_out)
    tls_vals = [p["tls_ms"] for p in probes_out if p["ok"] and isinstance(p["tls_ms"], (int, float))]
    tot_vals = [p["total_ms"] for p in probes_out if p["ok"] and isinstance(p["total_ms"], (int, float))]
    dns_bad = [p for p in probes_out if p["reason"].startswith("DNS_MISMATCH")]
    failed = [p for p in probes_out if not p["ok"]]

    return {
        "domain": domain,
        "expected_ip": expected_ip,
        "tier": entry["tier"],
        "group": entry["group"],
        "measurement_id": mid,
        "ok_count": ok_cnt,
        "total_count": tot_cnt,
        "ok_pct": round((ok_cnt / tot_cnt * 100.0), 1) if tot_cnt else 0.0,
        "median_tls_ms": int(round(statistics.median(tls_vals))) if tls_vals else None,
        "median_total_ms": int(round(statistics.median(tot_vals))) if tot_vals else None,
        "dns_mismatch_count": len(dns_bad),
        "failed_summary": [f"{p['network']}(AS{p['asn']},{p['city']}):{p['reason']}" for p in failed],
        "probes": probes_out,
    }


def main():
    ap = argparse.ArgumentParser(description="Probe all 9 entry domains from Russian eyeball ISPs via Globalping.")
    ap.add_argument("--probes", type=int, default=6, help="RU eyeball probes per domain (default 6)")
    ap.add_argument("--domains", nargs="*", default=[], help="Optional subset of domains to probe")
    ap.add_argument("--json-out", default="", help="Optional path to save full structured JSON output")
    args = ap.parse_args()

    token = load_token()
    if not token:
        print("GLOBALPING_TOKEN_MISSING", file=sys.stderr)
        sys.exit(2)

    targets = [d for d in DOMAINS if not args.domains or d["domain"] in args.domains]
    locations = select_ru_eyeball_locations(token, args.probes)

    started_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    started_epoch = int(time.time())

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, max(1, len(targets)))) as ex:
        futs = {ex.submit(probe_one_domain, t, locations, token): t["domain"] for t in targets}
        by_dom = {}
        for fut in concurrent.futures.as_completed(futs):
            r = fut.result()
            by_dom[r["domain"]] = r
        for t in targets:
            results.append(by_dom[t["domain"]])

    limits_info = {}
    try:
        lim, _ = api_request("GET", "/limits", token, timeout=10)
        rl = lim.get("rateLimit", {}).get("measurements", {}).get("create", {})
        limits_info = {
            "remaining": rl.get("remaining"),
            "limit": rl.get("limit"),
            "credits": lim.get("credits", {}).get("remaining"),
        }
    except Exception:
        pass

    summary = {
        "timestamp_utc": started_utc,
        "epoch": started_epoch,
        "probes_per_domain": args.probes,
        "domains": results,
        "limits": limits_info,
    }

    if args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(summary, f, ensure_ascii=False, indent=2)
            f.write("\n")

    print(f"GLOBALPING RU EYEBALL PROBE | {started_utc} | probes/domain={args.probes} | rate_rem={limits_info.get('remaining')}/{limits_info.get('limit')} credits={limits_info.get('credits')}")
    print(f"{'Domain':<20} {'Tier':<10} {'RU_OK':<8} {'TLS_ms':<7} {'Tot_ms':<7} {'DNS_Bad':<7} {'Failures'}")
    for r in results:
        ok_s = f"{r['ok_count']}/{r['total_count']}"
        tls_s = f"{r['median_tls_ms']}ms" if r.get("median_tls_ms") is not None else "-"
        tot_s = f"{r['median_total_ms']}ms" if r.get("median_total_ms") is not None else "-"
        fail_s = "; ".join(r.get("failed_summary", [])) or ("ERR:" + r["error"] if r.get("error") else "NONE")
        print(f"{r['domain']:<20} {r['tier']:<10} {ok_s:<8} {tls_s:<7} {tot_s:<7} {r.get('dns_mismatch_count', 0):<7} {fail_s}")


if __name__ == "__main__":
    main()
