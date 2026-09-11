#!/usr/bin/env bash
# ZhiYu-WAF 一键部署脚本
#
# 用法: bash deploy.sh <server_ip>
#
# 认证方式（按优先级）:
#   1. SSH 密钥（推荐，脚本不接触任何密码）
#   2. 环境变量 ZHIYU_WAF_SSH_PASSWORD
#   3. 交互式提示输入密码
#
# 可覆盖的环境变量: SSH_USER(默认 root)、SSH_PORT(默认 22)、
#                   KNOWN_HOSTS_FILE、DEPLOY_TAR
#
# 安全说明:
#   * 不再把密码作为命令行参数传入。命令行参数会出现在 ps 输出和 shell
#     历史中，因此密码改为通过环境变量或交互式输入，并交给 sshpass 的
#     SSHPASS 变量，避免出现在进程列表中。
#   * 不再使用 StrictHostKeyChecking=no。该选项会静默接受任意（包括被
#     篡改的）主机密钥，使每次部署都可能被中间人攻击。现在使用 accept-new，
#     首次连接固定主机密钥，之后若密钥变化则拒绝连接。
set -euo pipefail

usage() {
  echo "用法: bash deploy.sh <server_ip>" >&2
  echo "密码请通过环境变量 ZHIYU_WAF_SSH_PASSWORD 提供，或改用 SSH 密钥认证。" >&2
  echo "（出于安全考虑，不再支持把密码写在命令行参数里）" >&2
  exit 2
}

SERVER="${1:-}"
[ -n "$SERVER" ] || usage

# Reject anything that is not a plain host/IP. A value starting with "-" would
# otherwise be interpreted by ssh/scp as an option (e.g. -oProxyCommand=...).
if ! printf '%s' "$SERVER" | grep -Eq '^[A-Za-z0-9._:-]+$'; then
  echo "服务器地址格式不合法: $SERVER" >&2
  exit 2
fi

SSH_USER="${SSH_USER:-root}"
SSH_PORT="${SSH_PORT:-22}"
KNOWN_HOSTS_FILE="${KNOWN_HOSTS_FILE:-$HOME/.ssh/known_hosts}"
DEPLOY_TAR="${DEPLOY_TAR:-/tmp/zhiyu-waf-deploy.tar.gz}"

mkdir -p "$(dirname "$KNOWN_HOSTS_FILE")"
touch "$KNOWN_HOSTS_FILE"

SSH_OPTS=(
  -o "StrictHostKeyChecking=accept-new"
  -o "UserKnownHostsFile=$KNOWN_HOSTS_FILE"
  -o "ConnectTimeout=15"
)

PASSWORD="${ZHIYU_WAF_SSH_PASSWORD:-}"
if [ -z "$PASSWORD" ] && [ -t 0 ]; then
  read -r -s -p "请输入 ${SSH_USER}@${SERVER} 的 SSH 密码（留空则使用密钥认证）: " PASSWORD
  echo
fi

USE_SSHPASS=0
if [ -n "$PASSWORD" ]; then
  if ! command -v sshpass >/dev/null 2>&1; then
    echo "未找到 sshpass；请改用 SSH 密钥认证，或先安装 sshpass。" >&2
    exit 1
  fi
  export SSHPASS="$PASSWORD"
  USE_SSHPASS=1
fi

remote_scp() {
  if [ "$USE_SSHPASS" -eq 1 ]; then
    sshpass -e scp "${SSH_OPTS[@]}" -P "$SSH_PORT" "$@"
  else
    scp "${SSH_OPTS[@]}" -P "$SSH_PORT" "$@"
  fi
}

remote_ssh() {
  if [ "$USE_SSHPASS" -eq 1 ]; then
    sshpass -e ssh "${SSH_OPTS[@]}" -p "$SSH_PORT" "$@"
  else
    ssh "${SSH_OPTS[@]}" -p "$SSH_PORT" "$@"
  fi
}

if [ ! -f "$DEPLOY_TAR" ]; then
  echo "部署包不存在: $DEPLOY_TAR" >&2
  exit 1
fi

echo "==> 上传部署包..."
remote_scp "$DEPLOY_TAR" "${SSH_USER}@${SERVER}:/tmp/"

echo "==> 解压并部署..."
remote_ssh "${SSH_USER}@${SERVER}" bash -s <<'REMOTE'
set -e
mkdir -p /opt/zhiyu-waf
cd /opt/zhiyu-waf
tar xzf /tmp/zhiyu-waf-deploy.tar.gz
chmod +x zhiyu-waf
mkdir -p configs
rm -f /tmp/zhiyu-waf-deploy.tar.gz

# 创建 systemd 服务
cat > /etc/systemd/system/zhiyu-waf.service <<'EOF'
[Unit]
Description=ZhiYu-WAF
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/zhiyu-waf
ExecStart=/opt/zhiyu-waf/zhiyu-waf -config /opt/zhiyu-waf/configs/zhiyu-waf.yaml
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable zhiyu-waf
systemctl restart zhiyu-waf
echo "==> 服务已启动"
systemctl status zhiyu-waf --no-pager -l | head -20
REMOTE

echo "==> 部署完成！"
