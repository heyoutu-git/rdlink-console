#!/usr/bin/env bash
# scripts/smoke.sh —— RDLink 控制台端到端冒烟验证
#
# 做什么：编译 → 用临时数据库启动 → 登录 → 上报会话（含重复上报验证幂等）
#         → 检索 → 统计 → 导出 → 校验脱敏 → 清理退出。
#
# 用法：
#   bash scripts/smoke.sh
#
# 退出码：0 = 全部通过；非 0 = 有断言失败（具体见输出）。
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

PORT="${SMOKE_PORT:-18080}"
BASE="http://127.0.0.1:${PORT}"
DB="data/smoke.db"
LOG="data/smoke-server.log"
BIN="bin/rdlink-console.exe"
[ -f "bin/rdlink-console" ] && BIN="bin/rdlink-console"

PASS=0
FAIL=0
SERVER_PID=""

pass() { printf '  [PASS] %s\n' "$1"; PASS=$((PASS + 1)); }
fail() { printf '  [FAIL] %s\n' "$1"; FAIL=$((FAIL + 1)); }
info() { printf '\n== %s\n' "$1"; }

cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    sleep 1
    kill -9 "$SERVER_PID" 2>/dev/null || true
  fi
  # 兜底：Windows 下若进程未随 kill 退出，按镜像名清理本次启动的实例。
  taskkill //F //IM "$(basename "$BIN")" >/dev/null 2>&1 || true
  rm -f "$DB" "$DB-shm" "$DB-wal" 2>/dev/null || true
}
trap cleanup EXIT

info "1/8 编译"
go build -o "$BIN" ./cmd/rdlink-console 2>&1 || { echo "编译失败"; exit 1; }
pass "编译成功 ($BIN)"

rm -f "$DB" "$DB-shm" "$DB-wal"
mkdir -p data

info "2/8 启动服务 (监听 ${PORT})"
RDLINK_CONSOLE_LISTEN="127.0.0.1:${PORT}" \
RDLINK_CONSOLE_JWT_SECRET="smoke-test-secret-key-at-least-32-bytes-long" \
RDLINK_CONSOLE_BOOTSTRAP_ADMIN_USER="admin" \
RDLINK_CONSOLE_BOOTSTRAP_ADMIN_PASSWORD="SmokeTest!2026" \
RDLINK_CONSOLE_DB_DSN="$DB" \
RDLINK_CONSOLE_LOG_LEVEL="warn" \
"$BIN" > "$LOG" 2>&1 &
SERVER_PID=$!

ready=0
for _ in $(seq 1 40); do
  if curl -fsS -m 2 "${BASE}/healthz" >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.5
done
if [ "$ready" -ne 1 ]; then
  echo "服务未能在 20 秒内就绪，日志尾部："
  tail -20 "$LOG" 2>/dev/null
  exit 1
fi
pass "服务已就绪"

info "3/8 健康检查与版本"
HZ="$(curl -fsS -m 5 "${BASE}/healthz")"
echo "$HZ" | grep -q '"status":"ok"' && pass "healthz 返回 ok" || fail "healthz 异常: $HZ"
VER="$(curl -fsS -m 5 "${BASE}/api/v1/version")"
echo "$VER" | grep -q '"protocol":"1"' && pass "版本端点返回协议版本" || fail "版本端点异常: $VER"
[ -s "$LOG" ] || true

info "4/8 未认证访问应被拒绝"
CODE="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "${BASE}/api/v1/sessions")"
[ "$CODE" = "401" ] && pass "无令牌访问返回 401" || fail "无令牌访问返回 $CODE（期望 401）"

info "5/8 登录"
LOGIN_BODY='{"username":"admin","password":"SmokeTest!2026","device_id":"smoke-dev-1","my_id":"1262893008"}'
LOGIN_RESP="$(curl -fsS -m 10 -X POST "${BASE}/api/v1/auth/login" \
  -H 'Content-Type: application/json' -d "$LOGIN_BODY")"
TOKEN="$(printf '%s' "$LOGIN_RESP" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
if [ -n "$TOKEN" ]; then pass "登录成功并取得令牌"; else fail "登录失败: $LOGIN_RESP"; exit 1; fi

BAD="$(curl -s -o /dev/null -w '%{http_code}' -m 10 -X POST "${BASE}/api/v1/auth/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"wrong-password","device_id":"smoke-dev-1"}')"
[ "$BAD" = "401" ] && pass "错误口令返回 401" || fail "错误口令返回 $BAD（期望 401）"

info "6/8 上报会话（第二次为重复上报，验证幂等）"
SESSION='{"items":[{"session_id":"smoke-sess-0001","direction":0,"controller_id":"1262893008","controller_platform":"android","controlled_id":"306503597","controlled_platform":"windows","controlled_hostname":"DESKTOP-SMOKE","link_type":1,"started_at":1758300000000,"ended_at":1758300060000,"duration_ms":60000,"result":0,"fail_reason":"","local_ip":"112.17.241.177","remote_ip":"39.170.25.165","device_id":"smoke-dev-1"}]}'
R1="$(curl -fsS -m 10 -X POST "${BASE}/api/v1/audit/sessions" \
  -H 'Content-Type: application/json' -H "Authorization: Bearer ${TOKEN}" -d "$SESSION")"
echo "$R1" | grep -q '"status":"created"' && pass "首次上报 status=created" || fail "首次上报异常: $R1"

R2="$(curl -fsS -m 10 -X POST "${BASE}/api/v1/audit/sessions" \
  -H 'Content-Type: application/json' -H "Authorization: Bearer ${TOKEN}" -d "$SESSION")"
echo "$R2" | grep -q '"status":"updated"' && pass "重复上报 status=updated（幂等，未新增）" || fail "重复上报异常: $R2"

info "7/8 检索与统计"
LIST="$(curl -fsS -m 10 "${BASE}/api/v1/sessions?limit=10" -H "Authorization: Bearer ${TOKEN}")"
echo "$LIST" | grep -q '"total":1' && pass "会话总数=1（重复上报未产生第二条）" || fail "会话总数异常: $LIST"
echo "$LIST" | grep -q '112.17.\*\.\*' && pass "本地 IP 已打码（112.17.*.*）" || fail "IP 未打码: $LIST"
echo "$LIST" | grep -q '39.170.\*\.\*' && pass "对端 IP 已打码（39.170.*.*）" || fail "对端 IP 未打码: $LIST"
echo "$LIST" | grep -q '39\.170\.25\.165' && fail "明文 IP 泄露到响应中" || pass "响应中无明文公网 IP"

STATS="$(curl -fsS -m 10 "${BASE}/api/v1/sessions/stats" -H "Authorization: Bearer ${TOKEN}")"
echo "$STATS" | grep -q '"total":1' && pass "统计 total=1" || fail "统计异常: $STATS"
echo "$STATS" | grep -q '"direct":1' && pass "统计直连计数=1" || fail "直连统计异常: $STATS"

LOGS="$(curl -fsS -m 10 "${BASE}/api/v1/logins?limit=10" -H "Authorization: Bearer ${TOKEN}")"
echo "$LOGS" | grep -q '"action":"login"' && pass "登录留痕已记录" || fail "登录留痕缺失: $LOGS"
echo "$LOGS" | grep -q 'a\*\*\*' && pass "账号名已打码" || fail "账号名未打码: $LOGS"
echo "$LOGS" | grep -qi 'SmokeTest' && fail "登录留痕中出现口令明文" || pass "登录留痕中无口令明文"

info "8/8 导出与登出"
CSV="$(curl -fsS -m 10 "${BASE}/api/v1/sessions/export?format=csv" -H "Authorization: Bearer ${TOKEN}")"
echo "$CSV" | head -1 | grep -q 'session_id' && pass "CSV 导出含表头" || fail "CSV 导出异常"
echo "$CSV" | grep -q 'smoke-sess-0001' && pass "CSV 含上报记录" || fail "CSV 缺少记录"

LOGOUT_CODE="$(curl -s -o /dev/null -w '%{http_code}' -m 10 -X POST "${BASE}/api/v1/auth/logout" \
  -H "Authorization: Bearer ${TOKEN}")"
[ "$LOGOUT_CODE" = "204" ] && pass "登出返回 204" || fail "登出返回 $LOGOUT_CODE（期望 204）"

AFTER="$(curl -s -o /dev/null -w '%{http_code}' -m 10 "${BASE}/api/v1/sessions" -H "Authorization: Bearer ${TOKEN}")"
[ "$AFTER" = "401" ] && pass "登出后令牌立即失效（401）" || fail "登出后令牌仍可用（$AFTER）"

printf '\n========== 冒烟结果: 通过 %d / 失败 %d ==========\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || { echo "服务端日志尾部："; tail -30 "$LOG"; exit 1; }
exit 0
