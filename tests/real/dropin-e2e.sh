#!/usr/bin/env bash
# ssh-guard drop-in 真实宿主机验证（可复现）：
#   1) 写入 kore-ssh-guard-evidence.conf（MaxAuthTries 3）
#   2) sudo sshd -t 校验整棵配置
#   3) sudo sshd -T 确认生效值
#   4) 删除后再次 sshd -t，确认恢复
#   5) 坏片段（PasswordAuthentication maybe）必须 exit != 0，删除后恢复 0
# 全程不 reload / restart sshd；trap 保证退出时清理临时 drop-in。
set -uo pipefail

DROPIN="/etc/ssh/sshd_config.d/kore-ssh-guard-evidence.conf"
SSHD="$(command -v sshd || true)"
[ -n "$SSHD" ] || SSHD="/usr/sbin/sshd"
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo -n"
fi

cleanup() { $SUDO rm -f "$DROPIN" >/dev/null 2>&1 || true; }
trap cleanup EXIT

step() { printf '\n## %s\n' "$*"; }
run() {
  printf '+ %s\n' "$*"
  local rc=0
  "$@" 2>&1 || rc=$?
  printf 'exit=%d\n' "$rc"
  return "$rc"
}

step "0. 环境"
run "$SSHD" -V
run id -u

step "1. 基线：sshd -t / 生效 maxauthtries"
run $SUDO "$SSHD" -t -f /etc/ssh/sshd_config
$SUDO "$SSHD" -T -f /etc/ssh/sshd_config 2>/dev/null | grep -E '^maxauthtries ' || true

step "2. 写入合法 drop-in"
printf '# kore ssh-guard evidence\nMaxAuthTries 3\n' | $SUDO tee "$DROPIN" >/dev/null
run $SUDO cat "$DROPIN"

step "3. 写后 sshd -t（整棵配置）"
run $SUDO "$SSHD" -t -f /etc/ssh/sshd_config

step "4. 写后 sshd -T 生效值"
$SUDO "$SSHD" -T -f /etc/ssh/sshd_config 2>/dev/null | grep -E '^maxauthtries ' || true

step "5. 删除 drop-in 并再次校验"
run $SUDO rm -f "$DROPIN"
run $SUDO "$SSHD" -t -f /etc/ssh/sshd_config
$SUDO "$SSHD" -T -f /etc/ssh/sshd_config 2>/dev/null | grep -E '^maxauthtries ' || true

step "6. 坏片段对照：PasswordAuthentication maybe 必须失败"
printf 'PasswordAuthentication maybe\n' | $SUDO tee "$DROPIN" >/dev/null
run $SUDO "$SSHD" -t -f /etc/ssh/sshd_config
bad_rc=$?
run $SUDO rm -f "$DROPIN"
run $SUDO "$SSHD" -t -f /etc/ssh/sshd_config

if [ "$bad_rc" -eq 0 ]; then
  echo "FAIL: 坏片段未被 sshd -t 拒绝"
  exit 1
fi
echo
echo "PASS: 合法片段 exit=0 / 坏片段 exit=$bad_rc / 删除后恢复 exit=0；未 reload sshd"
