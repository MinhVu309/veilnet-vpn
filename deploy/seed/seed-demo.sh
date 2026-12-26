#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

if REPO_ROOT="$(git -C "${SCRIPT_DIR}" rev-parse --show-toplevel 2>/dev/null)"; then
  :
else
  REPO_ROOT="${DEFAULT_REPO_ROOT}"
fi

DB_PATH="${1:-${HOME}/demo/veilnet-demo.db}"
SCHEMA_PATH="${2:-${REPO_ROOT}/internal/store/migrations/001_init.sql}"

if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "Thieu sqlite3. Cai bang: sudo apt-get update && sudo apt-get install -y sqlite3" >&2
  exit 1
fi

if [[ ! -f "${SCHEMA_PATH}" ]]; then
  echo "Khong tim thay file schema: ${SCHEMA_PATH}" >&2
  exit 1
fi

if ! grep -qiE 'CREATE[[:space:]]+(TABLE|INDEX)[[:space:]]+IF[[:space:]]+NOT[[:space:]]+EXISTS' "${SCHEMA_PATH}"; then
  echo "Canh bao: ${SCHEMA_PATH} khong thay IF NOT EXISTS; chay lai lan 2 co the loi." >&2
fi

mkdir -p "$(dirname "${DB_PATH}")"
sqlite3 "${DB_PATH}" "PRAGMA busy_timeout = 5000;" < /dev/null
sqlite3 "${DB_PATH}" < "${SCHEMA_PATH}"

sqlite3 "${DB_PATH}" <<'SQL'
PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;

INSERT OR IGNORE INTO users (id, full_name, email, note, enabled, created_at) VALUES
  ('usr_demo_01', 'Nguyen Van An',  'an.demo@veilnet.local',  'Tai khoan demo hoat dong', 1, '2026-12-20T08:00:00Z'),
  ('usr_demo_02', 'Tran Thi Binh',  'binh.demo@veilnet.local', 'Device IP tinh',           1, '2026-12-20T08:05:00Z'),
  ('usr_demo_03', 'Le Minh Chau',   'chau.demo@veilnet.local', 'Tai khoan tam khoa',       0, '2026-12-20T08:10:00Z');

INSERT OR IGNORE INTO devices (id, user_id, name, public_key, static_ip, enabled, created_at, last_seen_at) VALUES
  ('dev_demo_01', 'usr_demo_01', 'laptop-demo-01', X'0101010101010101010101010101010101010101010101010101010101010101', '10.8.0.10', 1, '2026-12-20T08:15:00Z', '2026-12-25T06:00:00Z'),
  ('dev_demo_02', 'usr_demo_02', 'pc-demo-02',     X'0202020202020202020202020202020202020202020202020202020202020202', '10.8.0.11', 1, '2026-12-20T08:20:00Z', '2026-12-25T06:05:00Z'),
  ('dev_demo_03', 'usr_demo_03', 'phone-demo-03',  X'0303030303030303030303030303030303030303030303030303030303030303', NULL,        0, '2026-12-20T08:25:00Z', NULL);

COMMIT;
SQL

echo "Seed xong: ${DB_PATH}"
sqlite3 "${DB_PATH}" "SELECT 'users=' || COUNT(*) FROM users; SELECT 'devices=' || COUNT(*) FROM devices;"