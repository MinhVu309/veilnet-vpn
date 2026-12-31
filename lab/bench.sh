#!/usr/bin/env bash
set -euo pipefail

NS_SERVER="server"
NS_CLIENT="client-a"
NETEM_IFACE="vn-srv-h"
TARGET_DIRECT="203.0.113.10"
TARGET_VEILNET="10.8.0.1"
TARGET_WG="10.9.0.1"
IPERF_DURATION=10
PING_COUNT=20
MODES="direct,veilnet,wireguard"
SCENARIOS="baseline,loss1,loss5,loss10,delay100"
OUT_CSV="lab/bench-results.csv"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --modes) MODES="$2"; shift 2 ;;
    --scenarios) SCENARIOS="$2"; shift 2 ;;
    --duration) IPERF_DURATION="$2"; shift 2 ;;
    --ping-count) PING_COUNT="$2"; shift 2 ;;
    --netem-iface) NETEM_IFACE="$2"; shift 2 ;;
    --target-direct) TARGET_DIRECT="$2"; shift 2 ;;
    --target-veilnet) TARGET_VEILNET="$2"; shift 2 ;;
    --target-wg) TARGET_WG="$2"; shift 2 ;;
    --out) OUT_CSV="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help)
      echo "Dùng: sudo ./lab/bench.sh [--modes LIST] [--scenarios LIST] [--duration SEC] [--ping-count N] [--out FILE] [--dry-run]"
      exit 0 ;;
    *) echo "Tùy chọn không hợp lệ: $1" >&2; exit 1 ;;
  esac
done

IPERF_PID=""
cleanup() {
  [[ -n "${IPERF_PID}" ]] && kill "${IPERF_PID}" 2>/dev/null || true
  [[ ${DRY_RUN} -eq 0 ]] && tc qdisc del dev "${NETEM_IFACE}" root 2>/dev/null || true
}
trap cleanup EXIT

netem_args_for() {
  case "$1" in
    baseline) echo "" ;;
    loss1)    echo "loss 1%" ;;
    loss5)    echo "loss 5%" ;;
    loss10)   echo "loss 10%" ;;
    delay100) echo "delay 100ms" ;;
    *) echo "ERROR" ;;
  esac
}

target_for_mode() {
  case "$1" in
    direct)    echo "${TARGET_DIRECT}" ;;
    veilnet)   echo "${TARGET_VEILNET}" ;;
    wireguard) echo "${TARGET_WG}" ;;
    *) echo "ERROR" ;;
  esac
}

if [[ ${DRY_RUN} -eq 0 ]]; then
  [[ ${EUID} -eq 0 ]] || { echo "Cần chạy bằng sudo" >&2; exit 1; }
  for t in ip ping tc iperf3; do
    command -v "$t" >/dev/null 2>&1 || { echo "Thiếu $t (cài: sudo apt install -y iproute2 iputils-ping iperf3)" >&2; exit 1; }
  done
  ip netns list | awk '{print $1}' | grep -qx "${NS_SERVER}" || { echo "Chưa có netns. Chạy: sudo ./lab/netns-up.sh" >&2; exit 1; }
  ip netns exec "${NS_SERVER}" iperf3 -s -p 5201 >/dev/null 2>&1 &
  IPERF_PID=$!
  sleep 0.5
fi

mkdir -p "$(dirname "${OUT_CSV}")"
echo "timestamp,mode,scenario,target,throughput_mbps,rtt_avg_ms,packet_loss_pct" > "${OUT_CSV}"

IFS=',' read -r -a MODE_ARR <<< "${MODES}"
IFS=',' read -r -a SCEN_ARR <<< "${SCENARIOS}"

for scen in "${SCEN_ARR[@]}"; do
  na="$(netem_args_for "${scen}")"
  [[ "${na}" != "ERROR" ]] || { echo "Kịch bản sai: ${scen}" >&2; exit 1; }
  if [[ ${DRY_RUN} -eq 1 ]]; then
    echo "[DRY-RUN] netem ${scen}: ${na:-none} on ${NETEM_IFACE}"
  else
    tc qdisc del dev "${NETEM_IFACE}" root 2>/dev/null || true
    [[ -n "${na}" ]] && tc qdisc add dev "${NETEM_IFACE}" root netem ${na}
  fi

  for mode in "${MODE_ARR[@]}"; do
    tgt="$(target_for_mode "${mode}")"
    [[ "${tgt}" != "ERROR" ]] || { echo "Chế độ sai: ${mode}" >&2; exit 1; }
    if [[ ${DRY_RUN} -eq 1 ]]; then
      echo "[DRY-RUN] mode=${mode} scenario=${scen} target=${tgt}"
      continue
    fi
    if ! ip netns exec "${NS_CLIENT}" ping -c 5 -i 0.2 -W 2 "${tgt}" >/dev/null 2>&1; then
      echo "[SKIP] ${mode}/${scen}: không ping được ${tgt}"
      echo "$(date -Iseconds),${mode},${scen},${tgt},SKIP,SKIP,100" >> "${OUT_CSV}"
      continue
    fi
    po="$(ip netns exec "${NS_CLIENT}" ping -c "${PING_COUNT}" -i 0.2 "${tgt}" 2>/dev/null || true)"
    loss="$(echo "${po}" | awk -F',' '/packet loss/ {gsub(/[^0-9.]/, "", $3); print $3; exit}')"
    rtt="$(echo "${po}" | awk -F'/' '/rtt|round-trip/ {print $5; exit}')"
    io="$(ip netns exec "${NS_CLIENT}" iperf3 -c "${tgt}" -p 5201 -t "${IPERF_DURATION}" -f m 2>/dev/null || true)"
    mbps="$(echo "${io}" | awk '/receiver$/ {for(i=1;i<=NF;i++) if($(i+1)=="Mbits/sec") {print $i; exit}}')"
    echo "[OK] ${mode}/${scen}: ${mbps:-NA} Mbps | ${rtt:-NA} ms | ${loss:-NA}%"
    echo "$(date -Iseconds),${mode},${scen},${tgt},${mbps:-NA},${rtt:-NA},${loss:-NA}" >> "${OUT_CSV}"
  done
done
echo "[DONE] Đã lưu kết quả vào ${OUT_CSV}"
