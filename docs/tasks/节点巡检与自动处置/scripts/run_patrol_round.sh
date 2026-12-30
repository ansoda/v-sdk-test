#!/usr/bin/env bash
# 一键执行靠谱云 121 台（123 活跃 EIP：FRA 80VM/82EIP + MRS 41VM/41EIP）+ Zenlayer 法兰克福 60 台（60 EIP：主力 B2 + 4 路对称 A/B），合计 181 VM / 183 EIP 单轮完整巡检
# 完全自包含于本任务目录（scripts/ + state/），顺次执行 + 3 次重试以规避堡垒机 sshd 瞬时并发限流。
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="$(cd "${SCRIPT_DIR}/../state" && pwd)"
LAST_LOG="${STATE_DIR}/last_patrol_output.txt"
TMP_LOG="${STATE_DIR}/.last_patrol_output.tmp.$$"

# Mirror full stdout into state/last_patrol_output.txt for deterministic hourly Feishu reporting
exec > >(tee "${TMP_LOG}")
cleanup_log() {
  if [[ -f "${TMP_LOG}" ]]; then
    mv -f "${TMP_LOG}" "${LAST_LOG}" 2>/dev/null || true
  fi
}
trap cleanup_log EXIT

run_retry() {
  local label="$1"
  shift
  echo "=== ${label} ==="
  local attempt
  for attempt in 1 2 3; do
    if "$@"; then
      return 0
    fi
    echo "[retry ${label} ${attempt}/3]" >&2
    sleep 2
  done
  echo "[FAILED ${label} after 3 attempts]" >&2
  return 1
}

echo "=== CONCURRENT_SWAP_CHECK ==="
if ps aux | grep -E "swap_eip|prep_upgrade" | grep -v grep; then
  echo "WARN: active swap_eip/prep_upgrade process detected"
else
  echo "NONE"
fi

rc=0
run_retry MONITOR python3 "${SCRIPT_DIR}/monitor_kaopu_60_advisor.py" || rc=1
run_retry REPORT_ABC python3 "${SCRIPT_DIR}/report_abc_11.py" || rc=1
run_retry SCAN_2C4G python3 "${SCRIPT_DIR}/scan_2c4g_15m.py" || rc=1
run_retry CPU_MEM_BW python3 "${SCRIPT_DIR}/scan_cpu_mem_bw.py" || rc=1
run_retry SCAN_16KB python3 "${SCRIPT_DIR}/scan_16kb_stall.py" || rc=1
run_retry ZENLAYER_20 python3 "${SCRIPT_DIR}/monitor_zenlayer_20.py" || rc=1
run_retry SUBNET_EXPIRY python3 "${SCRIPT_DIR}/check_ip_subnet_expiry.py" --notify || rc=1
run_retry RPKI_PENDING python3 "${SCRIPT_DIR}/check_rpki_pending_subnets.py" --notify || rc=1

exit "$rc"
