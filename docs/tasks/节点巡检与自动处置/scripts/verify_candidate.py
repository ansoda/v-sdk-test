#!/usr/bin/env python3
"""Parallel secondary verification for <80% candidate Kaopu nodes:
  1. BI TiDB: nodes metadata + 5m RU buckets (All/NonAnd/And/RT/MF/BL/MTS) + product_code breakdown + cross-vendor RU fleet macro 5m trend.
  2. Globalping (RU=8, DE=2): TCP traceroute to node port (+ HTTPS HEAD with real SNI if port is 443/8443 REALITY).
Zero secrets hardcoded (uses local config/bi_mysql_pwd via kaopu_common).
"""
import argparse
import concurrent.futures
import json
import time
import urllib.request

import kaopu_common as C


def query_bi(ips, minutes):
    ips_sql = ",".join(f"'{ip}'" for ip in ips)
    secs = minutes * 60
    body = f"""
print("===NODES===")
print(q_raw("SELECT id, server, port, status, health, conns_num, ROUND(physical_load,2), delivery_mode, COALESCE(JSON_UNQUOTE(JSON_EXTRACT(config, '$.tls.server_name')), '-'), FROM_UNIXTIME(created_at) FROM nodes WHERE server IN ({ips_sql}) AND status=10 ORDER BY server;"), end="")

print("===RU_MACRO_30M===")
print(q_raw('''
SELECT FROM_UNIXTIME(window_start, '%H:%i') AS win,
       SUM(sample_count) AS n_all,
       ROUND(100*(SUM(sample_count)-SUM(b4))/NULLIF(SUM(sample_count),0),1) AS ok_all,
       ROUND(100*SUM(CASE WHEN client_asn=12389 THEN sample_count-b4 ELSE 0 END)/NULLIF(SUM(CASE WHEN client_asn=12389 THEN sample_count ELSE 0 END),0),1) AS rt,
       ROUND(100*SUM(CASE WHEN client_asn=31133 THEN sample_count-b4 ELSE 0 END)/NULLIF(SUM(CASE WHEN client_asn=31133 THEN sample_count ELSE 0 END),0),1) AS mf,
       ROUND(100*SUM(CASE WHEN client_asn IN (3216,8402) THEN sample_count-b4 ELSE 0 END)/NULLIF(SUM(CASE WHEN client_asn IN (3216,8402) THEN sample_count ELSE 0 END),0),1) AS bl,
       ROUND(100*SUM(CASE WHEN client_asn IN (8359,25159,29497) THEN sample_count-b4 ELSE 0 END)/NULLIF(SUM(CASE WHEN client_asn IN (8359,25159,29497) THEN sample_count ELSE 0 END),0),1) AS mts
FROM node_client_asn_stats FORCE INDEX (PRIMARY)
WHERE country_code='RU' AND window_start >= UNIX_TIMESTAMP() - 1800
GROUP BY window_start ORDER BY window_start;
'''), end="")

print("===BUCKETS_5M===")
print(q_raw('''
SELECT n.server,
       FROM_UNIXTIME(s.window_start, '%H:%i') AS win,
       SUM(s.sample_count) AS n_all,
       ROUND(100*(SUM(s.sample_count)-SUM(s.b4))/NULLIF(SUM(s.sample_count),0),1) AS ok_all,
       SUM(CASE WHEN s.product_code!='z1Zwtyzhg6GckCGU' THEN s.sample_count ELSE 0 END) AS n_nonand,
       ROUND(100*SUM(CASE WHEN s.product_code!='z1Zwtyzhg6GckCGU' THEN s.sample_count-s.b4 ELSE 0 END)/NULLIF(SUM(CASE WHEN s.product_code!='z1Zwtyzhg6GckCGU' THEN s.sample_count ELSE 0 END),0),1) AS ok_nonand,
       SUM(CASE WHEN s.product_code='z1Zwtyzhg6GckCGU' THEN s.sample_count ELSE 0 END) AS n_and,
       ROUND(100*SUM(CASE WHEN s.product_code='z1Zwtyzhg6GckCGU' THEN s.sample_count-s.b4 ELSE 0 END)/NULLIF(SUM(CASE WHEN s.product_code='z1Zwtyzhg6GckCGU' THEN s.sample_count ELSE 0 END),0),1) AS ok_and,
       ROUND(100*SUM(CASE WHEN s.client_asn=12389 THEN s.sample_count-s.b4 ELSE 0 END)/NULLIF(SUM(CASE WHEN s.client_asn=12389 THEN s.sample_count ELSE 0 END),0),1) AS rt,
       ROUND(100*SUM(CASE WHEN s.client_asn=31133 THEN s.sample_count-s.b4 ELSE 0 END)/NULLIF(SUM(CASE WHEN s.client_asn=31133 THEN s.sample_count ELSE 0 END),0),1) AS mf,
       ROUND(100*SUM(CASE WHEN s.client_asn IN (3216,8402) THEN s.sample_count-s.b4 ELSE 0 END)/NULLIF(SUM(CASE WHEN s.client_asn IN (3216,8402) THEN s.sample_count ELSE 0 END),0),1) AS bl,
       ROUND(100*SUM(CASE WHEN s.client_asn IN (8359,25159,29497) THEN s.sample_count-s.b4 ELSE 0 END)/NULLIF(SUM(CASE WHEN s.client_asn IN (8359,25159,29497) THEN s.sample_count ELSE 0 END),0),1) AS mts
FROM node_client_asn_stats s FORCE INDEX (PRIMARY)
JOIN nodes n ON n.id = s.node_id
WHERE n.server IN ({ips_sql}) AND n.status=10
  AND s.country_code='RU' AND s.window_start >= UNIX_TIMESTAMP() - {secs}
GROUP BY n.server, s.window_start ORDER BY n.server, s.window_start;
'''), end="")

print("===BY_PRODUCT_30M===")
print(q_raw('''
SELECT n.server, s.product_code, SUM(s.sample_count) AS n,
       ROUND(100*(SUM(s.sample_count)-SUM(s.b4))/NULLIF(SUM(s.sample_count),0),1) AS ok_pct
FROM node_client_asn_stats s FORCE INDEX (PRIMARY)
JOIN nodes n ON n.id = s.node_id
WHERE n.server IN ({ips_sql}) AND n.status=10
  AND s.country_code='RU' AND s.window_start >= UNIX_TIMESTAMP() - 1800
GROUP BY n.server, s.product_code ORDER BY n.server, n DESC;
'''), end="")

print("===RU_VS_NONRU_30M===")
print(q_raw('''
SELECT n.server,
       CASE WHEN s.country_code='RU' THEN 'RU' ELSE 'NON_RU' END AS geo,
       SUM(s.sample_count) AS n,
       ROUND(100*(SUM(s.sample_count)-SUM(s.b4))/NULLIF(SUM(s.sample_count),0),1) AS ok_pct
FROM node_client_asn_stats s FORCE INDEX (PRIMARY)
JOIN nodes n ON n.id = s.node_id
WHERE n.server IN ({ips_sql}) AND n.status=10
  AND s.window_start >= UNIX_TIMESTAMP() - 1800
GROUP BY n.server, geo ORDER BY n.server, geo;
'''), end="")
"""
    return C.run_bastion_bi_script(body, timeout=60, retries=4, expect_substr="===NODES===")


def gp_headers(is_post=False):
    h = {"User-Agent": "kaopu-ops/1.0"}
    if is_post:
        h["Content-Type"] = "application/json"
    tok = C.load_globalping_token()
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


def gp_run(payload):
    mid = None
    for att in range(4):
        try:
            req = urllib.request.Request(
                "https://api.globalping.io/v1/measurements",
                data=json.dumps(payload).encode(),
                headers=gp_headers(is_post=True),
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=20) as r:
                mid = json.loads(r.read())["id"]
            break
        except Exception as e:
            if att == 3:
                return None, f"POST ERR: {e}"
            time.sleep(2)
    for _ in range(20):
        time.sleep(2)
        try:
            get_req = urllib.request.Request(
                f"https://api.globalping.io/v1/measurements/{mid}",
                headers=gp_headers(is_post=False),
                method="GET",
            )
            with urllib.request.urlopen(get_req, timeout=20) as r:
                d = json.loads(r.read())
        except Exception:
            continue
        if d.get("status") == "finished":
            return d, None
    return None, "TIMEOUT"


def gp_tcp(ip, port):
    d, err = gp_run({
        "type": "traceroute",
        "target": ip,
        "measurementOptions": {"protocol": "TCP", "port": port},
        "locations": [{"country": "RU", "limit": 8}, {"country": "DE", "limit": 2}],
    })
    if err:
        return f"GP TCP {ip}:{port} -> {err}"
    ru_ok = ru_tot = de_ok = de_tot = 0
    fails = []
    for res in d.get("results", []):
        c = res["probe"]["country"]
        hops = res["result"].get("hops") or []
        reached = any(h.get("resolvedAddress") == ip for h in hops)
        if c == "RU":
            ru_tot += 1
            if reached:
                ru_ok += 1
            else:
                fails.append(f"RU:{res['probe'].get('city')}/{res['probe'].get('network')}")
        elif c == "DE":
            de_tot += 1
            if reached:
                de_ok += 1
            else:
                fails.append(f"DE:{res['probe'].get('city')}/{res['probe'].get('network')}")
    return f"GP TCP {ip}:{port} -> RU={ru_ok}/{ru_tot}, DE={de_ok}/{de_tot}, fails={fails}"


def gp_https_head(ip, port, sni):
    d, err = gp_run({
        "type": "http",
        "target": ip,
        "measurementOptions": {
            "protocol": "HTTPS",
            "port": port,
            "request": {"method": "HEAD", "host": sni, "path": "/"},
        },
        "locations": [{"country": "RU", "limit": 8}, {"country": "DE", "limit": 2}],
    })
    if err:
        return f"GP HTTPS {ip}:{port} (SNI={sni}) -> {err}"
    ru_ok = ru_tot = de_ok = de_tot = 0
    fails = []
    for res in d.get("results", []):
        c = res["probe"]["country"]
        st = res["result"].get("statusCode")
        ok = bool(st and int(st) < 500)
        if c == "RU":
            ru_tot += 1
            if ok:
                ru_ok += 1
            else:
                fails.append(f"RU:{res['probe'].get('city')}({st or res['result'].get('status')})")
        elif c == "DE":
            de_tot += 1
            if ok:
                de_ok += 1
            else:
                fails.append(f"DE:{res['probe'].get('city')}({st or res['result'].get('status')})")
    return f"GP HTTPS HEAD {ip}:{port} (SNI={sni}) -> RU={ru_ok}/{ru_tot}, DE={de_ok}/{de_tot}, fails={fails}"


def main():
    ap = argparse.ArgumentParser(description="Secondary verification for <80% Kaopu candidates")
    ap.add_argument("ips", nargs="+", help="One or more candidate node IPs")
    ap.add_argument("--minutes", type=int, default=60, help="BI 5m bucket lookback minutes (default 60)")
    args = ap.parse_args()

    bi_out = query_bi(args.ips, args.minutes)
    print(bi_out)

    node_meta = {}
    in_nodes = False
    for line in bi_out.splitlines():
        if line == "===NODES===":
            in_nodes = True
            continue
        if line.startswith("==="):
            in_nodes = False
            continue
        if in_nodes and line.strip():
            parts = line.split("\t")
            if len(parts) >= 9:
                node_meta[parts[1]] = (int(parts[2]), parts[8])

    gp_auth = "token" if C.load_globalping_token() else "anon"
    print(f"===GLOBALPING (auth={gp_auth})===")
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = []
        for ip in args.ips:
            port, sni = node_meta.get(ip, (2083, "-"))
            futs.append(ex.submit(gp_tcp, ip, port))
            if port in (443, 8443) and sni and sni != "-":
                futs.append(ex.submit(gp_https_head, ip, port, sni))
        for f in futs:
            print(f.result())

    print("===HOST_16KB_TCP===")
    import os
    import subprocess
    import sys
    scan_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan_16kb_stall.py")
    if os.path.exists(scan_script):
        try:
            p = subprocess.run(
                [sys.executable, scan_script, "--no-state", "--forensics", *args.ips],
                capture_output=True,
                text=True,
                timeout=35,
            )
            print((p.stdout or p.stderr).strip())
        except Exception as e:
            print(f"[WARN] scan_16kb_stall failed: {e}")


if __name__ == "__main__":
    main()
