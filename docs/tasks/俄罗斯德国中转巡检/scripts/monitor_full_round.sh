#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_SCRIPT="$SCRIPT_DIR/monitor_chain_v2.sh"

echo "########################################################################"
echo "FULL 11-NODE ROUND | Local: $(date '+%Y-%m-%d %H:%M:%S %Z') | UTC: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
echo "########################################################################"

bash "$BASE_SCRIPT" 300

echo ""
echo "=== ZSTD TUNNELS + DISK & LOG SIZE SNAPSHOT (ALL 11 NODES) ==="
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

check_node() {
  local label="$1" ssh_target="$2" has_zstd="$3" extra_18090="$4"
  local attempt
  for attempt in 1 2 3; do
    if ssh -o ConnectTimeout=20 -o BatchMode=yes -o StrictHostKeyChecking=no "$ssh_target" "
    df_line=\$(df -Pm / | awk 'NR==2 {printf \"disk_used=%sMB/%sMB(%s) avail=%sMB\", \$3, \$2, \$5, \$4}')
    log_mb=\$(sudo du -sm /var/log/nginx 2>/dev/null | awk '{print \$1}' || du -sm /var/log/nginx 2>/dev/null | awk '{print \$1}')
    j_sz=\$(journalctl --disk-usage 2>/dev/null | grep -oE '[0-9.]+[KMGT]' | head -n1 || echo '?')
    swap_line=\$(free -m | awk '/^Swap:/ {printf \"swap=%s/%sMB\", \$3, \$2}')
    printf '%-20s %s | nginx_log=%sMB | journal=%s | %s\n' '$label' \"\$df_line\" \"\${log_mb:-?}\" \"\${j_sz:-?}\" \"\$swap_line\"
    if [ '$has_zstd' = '1' ]; then
      rss=\$(ps -o rss= -C relay-zstd-tunnel 2>/dev/null | paste -sd+ - | bc 2>/dev/null || ps -o rss= -C relay-zstd-tunnel 2>/dev/null | head -n1 | tr -d ' ')
      snap_ts=\$(date -u +%s)
      st=\$(curl -s --max-time 2 http://127.0.0.1:18089/status || echo 'ERR')
      cw=\$(ss -tan | awk '(\$4 ~ /:1808[0-5]\$/ || \$5 ~ /:1808[0-5]\$/ || \$4 ~ /:744[3-6]\$/ || \$5 ~ /:744[3-6]\$/ || \$4 ~ /:443\$/ || \$5 ~ /:443\$/) && \$1==\"CLOSE-WAIT\" {n++} END{print n+0}')
      tw=\$(ss -tan | awk '(\$4 ~ /:1808[0-5]\$/ || \$5 ~ /:1808[0-5]\$/ || \$4 ~ /:744[3-6]\$/ || \$5 ~ /:744[3-6]\$/ || \$4 ~ /:443\$/ || \$5 ~ /:443\$/) && \$1==\"TIME-WAIT\" {n++} END{print n+0}')
      echo \"  zstd_18089 (ts=\${snap_ts} rss=\${rss:-0}KB CW=\$cw TW=\$tw): \$st\"
    fi
    if [ -n '$extra_18090' ]; then
      st90=\$(curl -s --max-time 2 http://127.0.0.1:18090/status || echo 'ERR')
      echo \"  $extra_18090: \$st90\"
    fi
  " > "$TMP/$label.out" 2>&1; then
      return 0
    fi
    sleep "$attempt"
  done
}

check_node "01_game-ru"          "ubuntu@123.58.193.244" 1 "zstd_7443" &
check_node "02_game-de"          "ubuntu@128.1.42.189"   1 "zstd_443_kaopu" &
check_node "03_dramacloud.click" "ubuntu@51.250.0.119"   1 "" &
check_node "04_finedaily.click"  "ubuntu@84.201.131.190" 1 "" &
check_node "05_tech52.org"       "ubuntu@89.169.134.109" 1 "" &
check_node "06_finefuzzy.click"  "ubuntu@84.201.172.157" 1 "" &
check_node "07_basearena.click"  "ubuntu@89.169.145.64"  1 "" &
check_node "08_mphmedia.pro"     "root@204.3.213.107"    1 "" &
check_node "09_dramamore.click"  "root@204.3.213.143"    1 "" &
check_node "10_eastframe.click"  "ubuntu@51.250.10.246"  1 "" &
check_node "11_fastspeed.click"  "ubuntu@89.169.133.78"  1 "" &
wait

for f in "$TMP"/*.out; do
  cat "$f"
done
echo "ROUND_END | UTC: $(date -u '+%Y-%m-%d %H:%M:%S UTC') | EPOCH: $(date -u +%s)"
