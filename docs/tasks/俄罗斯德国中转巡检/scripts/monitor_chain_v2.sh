#!/usr/bin/env bash
set -u

WINDOW_SEC="${1:-300}"
NOW_UTC=$(date -u +"%Y-%m-%d %H:%M:%S UTC")
NOW_CST=$(date +"%Y-%m-%d %H:%M:%S %Z")
echo "========================================================================"
echo "DEEP CHAIN MONITOR v2 | Local: $NOW_CST | UTC: $NOW_UTC | Window: ${WINDOW_SEC}s"
echo "========================================================================"

TMPDIR_MON=$(mktemp -d)
trap 'rm -rf "$TMPDIR_MON"' EXIT

# Helper python script for analyzing nginx JSON access log errors & latencies
read -r -d '' PY_ANALYZE << 'EOF' || true
import sys, os, json, time, collections, subprocess, re
from datetime import datetime

win = int(sys.argv[1])
log_path = sys.argv[2]
max_lines = int(sys.argv[3])
mode = sys.argv[4]  # "relay" or "edge"

cutoff = time.time() - win

def read_tail(fn, n):
    if not os.path.exists(fn):
        return []
    p = subprocess.Popen(["tail", "-n", str(n), fn], stdout=subprocess.PIPE, text=True, errors="ignore")
    out = p.stdout.readlines()
    p.wait()
    return out

def norm_uri(uri):
    if uri.startswith("/api/v3/feed"): return "/api/v3/feed*"
    if uri.startswith("/api/v3/tfeed"): return "/api/v3/tfeed*"
    if uri.startswith("/api/v2/feed"): return "/api/v2/feed*"
    if uri.startswith("/api/v2/tfeed"): return "/api/v2/tfeed*"
    if uri.startswith("/api/v2/pulse"): return "/api/v2/pulse*"
    if re.match(r"^/api/v3/sun/[^/]+/init$", uri): return "/api/v3/sun/*/init"
    if re.match(r"^/api/v3/sun/[^/]+/echo", uri): return "/api/v3/sun/*/echo*"
    if uri.startswith("/api/v3/sun/tfeed"): return "/api/v3/sun/tfeed*"
    if uri.startswith("/checkout/"):
        return re.sub(r"^/checkout/[^/]+", "/checkout/<id>", uri)
    return uri[:64]

lines = read_tail(log_path, max_lines)
if lines:
    try:
        first_t = datetime.fromisoformat(json.loads(lines[0])["time"]).timestamp()
        if first_t > cutoff:
            lines = read_tail(log_path + ".1", max_lines) + lines
    except Exception:
        pass
else:
    lines = read_tail(log_path + ".1", max_lines)

st_cnt = collections.Counter()
err_groups = collections.Counter()
err_rts = collections.defaultdict(list)
biz_5xx = []
host_cnt = collections.Counter()
pay_cnt = collections.defaultdict(lambda: collections.Counter())
rts = []
up_new = 0
total = 0

for line in lines:
    try:
        d = json.loads(line)
        t = datetime.fromisoformat(d["time"]).timestamp()
    except Exception:
        continue
    if t < cutoff:
        continue
    total += 1
    st = int(d.get("status", 0) or 0)
    uri = d.get("uri", "")
    method = d.get("method", "")
    up_st = str(d.get("upstream_status", "-"))
    host = d.get("host", "")
    rt = float(d.get("request_time", 0) or 0)

    st_cnt[st] += 1
    if mode == "relay":
        host_cnt[host] += 1
        uct = str(d.get("upstream_connect_time", "0"))
        if uct not in ("0.000", "0", "-", ""):
            up_new += 1

    if len(rts) < 30000:
        rts.append(rt)

    nuri = norm_uri(uri)
    if "/payments/" in uri or uri.startswith("/checkout"):
        pay_cnt[f"{method} {nuri}"][st] += 1

    if st >= 400:
        ekey = (st, up_st, f"{method} {nuri}")
        err_groups[ekey] += 1
        if len(err_rts[ekey]) < 2000:
            err_rts[ekey].append(rt)
        if st >= 500 and uri != "/":
            if len(biz_5xx) < 12:
                biz_5xx.append(f'{d.get("time")} host={host} ip={d.get("remote_addr")} {method} {uri} st={st} up={up_st} rt={rt:.3f}s urt={d.get("upstream_response_time")}')

rts.sort()
p50 = rts[len(rts)//2] if rts else 0.0
p95 = rts[int(len(rts)*0.95)] if rts else 0.0
p99 = rts[int(len(rts)*0.99)] if rts else 0.0
ok_cnt = st_cnt[200] + st_cnt[201] + st_cnt[204] + st_cnt[301] + st_cnt[302] + st_cnt[304]
ok_pct = (ok_cnt / total * 100.0) if total else 100.0

print(f"reqs={total} (~{total/max(win,1):.1f} QPS) ok={ok_pct:.2f}% p50={p50:.3f}s p95={p95:.3f}s p99={p99:.3f}s status={dict(sorted(st_cnt.items()))}")
if mode == "relay":
    print(f"hosts={dict(host_cnt.most_common(12))} | up_new_conn={up_new}/{total} ({up_new/max(total,1)*100:.2f}%)")
if pay_cnt:
    print(f"payments_checkout={ {k: dict(sorted(v.items())) for k, v in sorted(pay_cnt.items())} }")
print(f"biz_5xx_count={len(biz_5xx)}")
for x in biz_5xx:
    print("  BIZ_5XX:", x)
if err_groups:
    print("top_errors (count | st/up_st | p50/max_rt | endpoint):")
    for (st, up_st, ep), cnt in err_groups.most_common(12):
        ts = sorted(err_rts[(st, up_st, ep)])
        ep50 = ts[len(ts)//2] if ts else 0
        epmx = ts[-1] if ts else 0
        print(f"  {cnt:6d}  st={st}/up={up_st:<4s}  p50={ep50:.3f}s max={epmx:.3f}s  {ep}")
EOF

# Function to inspect a relay node (game-ru or game-de)
check_relay() {
  local name="$1" host="$2" alog="$3" elog="$4" services="$5"
  ssh -o BatchMode=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=no "ubuntu@$host" \
    "NAME='$name' HOST='$host' ALOG='$alog' ELOG='$elog' SERVICES='$services' WINDOW_SEC='$WINDOW_SEC' bash -s" << REMOTE > "$TMPDIR_MON/${name}.txt" 2>&1 &
echo "=== [$name] $host ==="
cores=\$(nproc)
load=\$(awk '{print \$1","\$2","\$3}' /proc/loadavg)
cpu=\$(vmstat 1 2 | awk 'END{printf "us=%s%% sy=%s%% id=%s%% wa=%s%% st=%s%%", \$13,\$14,\$15,\$16,\$17}')
mem=\$(free -m | awk '/Mem:/{printf "%d/%dMB(avail=%dMB)", \$3,\$2,\$7}')
disk=\$(df -h / | awk 'NR==2{printf "%s(avail=%s)", \$5,\$4}')
echo "sys: \${cores}C load=\$load | cpu: \$cpu | mem: \$mem | disk: \$disk"
echo -n "services: "
for s in \$SERVICES; do printf "%s=%s " "\$s" "\$(systemctl is-active "\$s" 2>/dev/null || echo unknown)"; done
echo ""
echo -n "nginx_status: "
sudo curl -sS --unix-socket /run/nginx-performance-status.sock http://localhost/status 2>/dev/null | tr '\n' ' ' || true
echo ""
echo -n "zstd_tunnel: "
curl -sS --max-time 2 http://127.0.0.1:18089/status 2>/dev/null | tr '\n' ' ' || true
echo ""
read rx1 tx1 < <(awk '/eth0:/{print \$2, \$10}' /proc/net/dev)
sleep 1
read rx2 tx2 < <(awk '/eth0:/{print \$2, \$10}' /proc/net/dev)
awk -v r1="\$rx1" -v r2="\$rx2" -v t1="\$tx1" -v t2="\$tx2" 'BEGIN{printf "eth0_bw: rx=%.2fMbps tx=%.2fMbps\n", (r2-r1)*8/1e6, (t2-t1)*8/1e6}'
echo "error_log: \$(sudo stat -c '%s bytes (mtime %y)' "\$ELOG" 2>/dev/null)"
sudo tail -n 5 "\$ELOG" 2>/dev/null || true
sudo python3 - "\$WINDOW_SEC" "\$ALOG" 650000 relay << 'PYEOF'
$PY_ANALYZE
PYEOF
REMOTE
}

# Function to inspect an edge node
check_edge() {
  local cloud="$1" domain="$2" target="$3" alog="$4" elog="$5" maxl="$6"
  ssh -o BatchMode=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=no "$target" \
    "CLOUD='$cloud' DOMAIN='$domain' ALOG='$alog' ELOG='$elog' MAXL='$maxl' WINDOW_SEC='$WINDOW_SEC' bash -s" << REMOTE > "$TMPDIR_MON/${domain}.txt" 2>&1 &
echo "=== [$cloud] $domain ($target) ==="
cores=\$(nproc)
load=\$(awk '{print \$1","\$2","\$3}' /proc/loadavg)
cpu=\$(vmstat 1 2 | awk 'END{printf "us=%s%% sy=%s%% id=%s%% wa=%s%% st=%s%%", \$13,\$14,\$15,\$16,\$17}')
mem=\$(free -m | awk '/Mem:/{printf "%d/%dMB(avail=%dMB)", \$3,\$2,\$7}')
disk=\$(df -h / | awk 'NR==2{printf "%s(avail=%s)", \$5,\$4}')
ng=\$(systemctl is-active nginx 2>/dev/null || echo unknown)
st=\$(sudo curl -sS --unix-socket /run/nginx-performance-status.sock http://localhost/status 2>/dev/null | awk 'NR==1{a=\$3} NR==4{printf "active=%s R=%s W=%s Wait=%s", a,\$2,\$4,\$6}' || echo "na")
echo "sys: \${cores}C load=\$load | cpu: \$cpu | mem: \$mem | disk: \$disk | nginx=\$ng (\$st)"
err_total=\$(sudo wc -l "\$ELOG" 2>/dev/null | awk '{print \$1}')
err_non_deriv=\$(sudo grep -v 'failed during derivation' "\$ELOG" 2>/dev/null | wc -l)
echo "error_log: total_lines=\${err_total:-0} non_tls_deriv=\${err_non_deriv:-0} (mtime \$(sudo stat -c '%y' "\$ELOG" 2>/dev/null | cut -d. -f1))"
if [ "\${err_non_deriv:-0}" -gt 0 ]; then
  sudo grep -v 'failed during derivation' "\$ELOG" 2>/dev/null | tail -n 5
fi
sudo python3 - "\$WINDOW_SEC" "\$ALOG" "\$MAXL" edge << 'PYEOF'
$PY_ANALYZE
PYEOF
REMOTE
}

# Launch all 11 nodes in parallel!
check_relay "game-ru" "123.58.193.244" "/var/log/nginx/edge.venusedu.pro.access.log" "/var/log/nginx/edge.venusedu.pro.error.log" "nginx relay-zstd-tunnel relay-zstd-tunnel-in certbot.timer"
check_relay "game-de" "128.1.42.189"   "/var/log/nginx/bi-relay.access.log"         "/var/log/nginx/bi-relay.error.log"         "nginx relay-zstd-tunnel relay-zstd-tunnel-kaopu relay-upstream-dns-watch.timer"

check_edge "Yandex" "dramacloud.click" "ubuntu@51.250.0.119"   "/var/log/nginx/dramacloud.click.access.log" "/var/log/nginx/dramacloud.click.error.log" 650000
check_edge "Kaopu"  "dramamore.click"  "root@204.3.213.143"    "/var/log/nginx/dramamore.click.access.log"  "/var/log/nginx/dramamore.click.error.log"  60000
check_edge "Kaopu"  "mphmedia.pro"     "root@204.3.213.107"    "/var/log/nginx/mphmedia.pro.access.log"     "/var/log/nginx/mphmedia.pro.error.log"     30000
check_edge "Yandex" "tech52.org"       "ubuntu@89.169.134.109" "/var/log/nginx/tech52.org.access.log"       "/var/log/nginx/tech52.org.error.log"       20000
check_edge "Yandex" "finefuzzy.click"  "ubuntu@84.201.172.157" "/var/log/nginx/finefuzzy.click.access.log"  "/var/log/nginx/finefuzzy.click.error.log"  20000
check_edge "Yandex" "basearena.click"  "ubuntu@89.169.145.64"  "/var/log/nginx/basearena.click.access.log"  "/var/log/nginx/basearena.click.error.log"  20000
check_edge "Yandex" "finedaily.click"  "ubuntu@84.201.131.190" "/var/log/nginx/finedaily.click.access.log"  "/var/log/nginx/finedaily.click.error.log"  20000
check_edge "Yandex" "eastframe.click"  "ubuntu@51.250.10.246"  "/var/log/nginx/eastframe.click.access.log"  "/var/log/nginx/eastframe.click.error.log"  20000
check_edge "Yandex" "fastspeed.click"  "ubuntu@89.169.133.78"  "/var/log/nginx/fastspeed.click.access.log"  "/var/log/nginx/fastspeed.click.error.log"  20000

wait

for k in game-ru game-de dramacloud.click dramamore.click mphmedia.pro tech52.org finefuzzy.click basearena.click finedaily.click eastframe.click fastspeed.click; do
  cat "$TMPDIR_MON/${k}.txt"
  echo ""
done
