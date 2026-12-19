#!/usr/bin/env bash
# Aurora ID 公网域名绑定脚本
# 用法: sudo ./deploy/bind-domain.sh <认证中心域名> <示例应用域名> [测试应用域名]
#   例: sudo ./deploy/bind-domain.sh sso.example.com app.example.com test.example.com
#   第三个参数可选；不提供时测试应用仅在 http://localhost:4200 本机使用（不写入 Caddy）。
# 可选环境变量: NODE_BIN、RUN_USER、AUTH_UPSTREAM、RP_UPSTREAM、TEST_UPSTREAM、CADDYFILE、SKIP_VERIFY=1
set -euo pipefail

AUTH_HOST="${1:-}"
RP_HOST="${2:-}"
TEST_HOST="${3:-}"
if [ -z "$AUTH_HOST" ] || [ -z "$RP_HOST" ]; then
  echo "用法: sudo $0 <认证中心域名> <示例应用域名> [测试应用域名]" >&2
  echo "示例: sudo $0 sso.example.com app.example.com test.example.com" >&2
  exit 1
fi

HOST_RE='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'
if ! [[ "$AUTH_HOST" =~ $HOST_RE ]] || ! [[ "$RP_HOST" =~ $HOST_RE ]]; then
  echo "域名格式不合法：$AUTH_HOST / $RP_HOST" >&2
  exit 1
fi
if [ -n "$TEST_HOST" ] && ! [[ "$TEST_HOST" =~ $HOST_RE ]]; then
  echo "测试应用域名格式不合法：$TEST_HOST" >&2
  exit 1
fi
if [ "$AUTH_HOST" = "$RP_HOST" ] || { [ -n "$TEST_HOST" ] && { [ "$TEST_HOST" = "$AUTH_HOST" ] || [ "$TEST_HOST" = "$RP_HOST" ]; }; }; then
  echo "三个域名必须互不相同（Caddy 需要按 Host 分流）" >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 sudo 运行本脚本（需要写 /etc/caddy、/etc/aurora-id 与 systemd）" >&2
  exit 1
fi

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_USER="${RUN_USER:-${SUDO_USER:-ubuntu}}"
NODE_BIN="${NODE_BIN:-/usr/bin/node}"
[ -x "$NODE_BIN" ] || NODE_BIN="$(command -v node)"
AUTH_UPSTREAM="${AUTH_UPSTREAM:-127.0.0.1:4000}"
RP_UPSTREAM="${RP_UPSTREAM:-127.0.0.1:4100}"
TEST_UPSTREAM="${TEST_UPSTREAM:-127.0.0.1:4200}"
CADDYFILE="${CADDYFILE:-/etc/caddy/Caddyfile}"
ENV_DIR="/etc/aurora-id"
CADDY_BIN="$(command -v caddy || echo /usr/local/bin/caddy)"

if [ -n "$TEST_HOST" ]; then
  TEST_APP_PUBLIC_URL="https://$TEST_HOST"
else
  TEST_APP_PUBLIC_URL="http://localhost:4200"
fi

echo "==> 项目目录: $APP_DIR"
echo "==> 运行用户: $RUN_USER，Node: $NODE_BIN"
echo "==> 认证中心: https://$AUTH_HOST  →  $AUTH_UPSTREAM"
echo "==> 示例应用: https://$RP_HOST  →  $RP_UPSTREAM"
if [ -n "$TEST_HOST" ]; then
  echo "==> 测试应用: https://$TEST_HOST  →  $TEST_UPSTREAM"
else
  echo "==> 测试应用: 未指定公网域名，仅本机 http://localhost:4200 使用"
fi

id "$RUN_USER" >/dev/null 2>&1 || { echo "运行用户不存在: $RUN_USER" >&2; exit 1; }
[ -x "$NODE_BIN" ] || { echo "找不到可执行的 node: $NODE_BIN" >&2; exit 1; }
[ -x "$CADDY_BIN" ] || { echo "找不到 caddy: $CADDY_BIN" >&2; exit 1; }
[ -f "$CADDYFILE" ] || { echo "找不到 Caddy 配置: $CADDYFILE" >&2; exit 1; }

# ---------- 1. 环境变量文件 ----------
mkdir -p "$ENV_DIR"
cat > "$ENV_DIR/auth.env" <<EOF
# 由 deploy/bind-domain.sh 生成于 $(date -u +%Y-%m-%dT%H:%M:%SZ)
PORT=4000
HOST=127.0.0.1
ISSUER=https://$AUTH_HOST
PUBLIC_RP_URL=https://$RP_HOST
PUBLIC_TEST_APP_URL=$TEST_APP_PUBLIC_URL
COOKIE_SECURE=1
TRUST_PROXY=1
DATA_DIR=$APP_DIR/data
LOG_LEVEL=info
EOF
cat > "$ENV_DIR/rp.env" <<EOF
# 由 deploy/bind-domain.sh 生成于 $(date -u +%Y-%m-%dT%H:%M:%SZ)
RP_PORT=4100
RP_HOST=127.0.0.1
RP_BASE_URL=https://$RP_HOST
AURORA_ISSUER=https://$AUTH_HOST
RP_CLIENT_ID=demo-web-app
EOF
chmod 644 "$ENV_DIR/auth.env" "$ENV_DIR/rp.env"
if [ -n "$TEST_HOST" ]; then
  cat > "$ENV_DIR/test-app.env" <<EOF
# 由 deploy/bind-domain.sh 生成于 $(date -u +%Y-%m-%dT%H:%M:%SZ)
TEST_APP_PORT=4200
TEST_APP_HOST=127.0.0.1
TEST_APP_BASE_URL=https://$TEST_HOST
AURORA_ISSUER=https://$AUTH_HOST
TEST_APP_CLIENT_ID=test-app
EOF
  chmod 644 "$ENV_DIR/test-app.env"
fi
chmod 755 "$ENV_DIR"

# ---------- 2. systemd 服务 ----------
UNITS="aurora-auth aurora-rp"
ENABLE_UNITS="aurora-auth aurora-rp"
if [ -n "$TEST_HOST" ]; then
  UNITS="$UNITS aurora-test-app"
  ENABLE_UNITS="$ENABLE_UNITS aurora-test-app"
fi
for unit in $UNITS; do
  sed -e "s|__NODE_BIN__|$NODE_BIN|g" -e "s|__APP_DIR__|$APP_DIR|g" -e "s|__RUN_USER__|$RUN_USER|g" \
    "$APP_DIR/deploy/systemd/$unit.service" > "/etc/systemd/system/$unit.service"
  chmod 644 "/etc/systemd/system/$unit.service"
done
systemctl daemon-reload
systemctl enable $ENABLE_UNITS >/dev/null

# 端口被非 systemd 进程占用时给出明确提示，避免启动失败难以排查
PORTS="4000:aurora-auth 4100:aurora-rp"
if [ -n "$TEST_HOST" ]; then PORTS="$PORTS 4200:aurora-test-app"; fi
for pair in $PORTS; do
  port="${pair%%:*}"
  svc="${pair##*:}"
  holder="$(ss -ltnpH "sport = :$port" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2 || true)"
  if [ -n "$holder" ]; then
    mainpid="$(systemctl show -p MainPID --value "$svc" 2>/dev/null || true)"
    if [ "$holder" = "$mainpid" ]; then
      echo "==> 端口 $port 由 systemd 服务 $svc 持有（pid $holder），稍后由 systemctl restart 接管"
      continue
    fi
    cmd="$(ps -o args= -p "$holder" 2>/dev/null || true)"
    case "$cmd" in
      *src/server.js*|*rp-demo/server.js*|*test-app/server.js*) echo "==> 发现旧的手工进程占用 $port (pid $holder)，先将其停止"; kill "$holder" 2>/dev/null || true; sleep 0.5 ;;
      *) echo "!! 端口 $port 被其他进程占用: pid=$holder cmd=$cmd" >&2; echo "   请先释放该端口后再运行本脚本。" >&2; exit 1 ;;
    esac
  fi
done

# ---------- 3. Caddy 站点配置 ----------
BACKUP="$CADDYFILE.bak.aurora.$(date +%Y%m%d%H%M%S)"
cp -a "$CADDYFILE" "$BACKUP"
echo "==> 已备份 Caddyfile: $BACKUP"

TMPFILE="$(mktemp)"
awk '
  /^# >>> aurora-id/ { skip=1; next }
  /^# <<< aurora-id/ { skip=0; next }
  skip != 1 { print }
' "$CADDYFILE" > "$TMPFILE"
printf '\n' >> "$TMPFILE"
cat >> "$TMPFILE" <<EOF
# >>> aurora-id (managed by $APP_DIR/deploy/bind-domain.sh — 请勿手工修改本段)
$AUTH_HOST {
	encode zstd gzip
	reverse_proxy $AUTH_UPSTREAM {
		header_up X-Real-IP {remote_host}
	}
	header {
		Strict-Transport-Security "max-age=31536000"
		-Server
	}
}

$RP_HOST {
	encode zstd gzip
	reverse_proxy $RP_UPSTREAM {
		header_up X-Real-IP {remote_host}
	}
	header {
		Strict-Transport-Security "max-age=31536000"
		-Server
	}
}
EOF
if [ -n "$TEST_HOST" ]; then
  cat >> "$TMPFILE" <<EOF

$TEST_HOST {
	encode zstd gzip
	reverse_proxy $TEST_UPSTREAM {
		header_up X-Real-IP {remote_host}
	}
	header {
		Strict-Transport-Security "max-age=31536000"
		-Server
	}
}
EOF
fi
cat >> "$TMPFILE" <<EOF
# <<< aurora-id
EOF
if "$CADDY_BIN" validate --config "$TMPFILE" --adapter caddyfile >/tmp/aurora-caddy-validate.log 2>&1; then
  install -m 644 -o root -g root "$TMPFILE" "$CADDYFILE"
  rm -f "$TMPFILE"
  echo "==> Caddy 配置校验通过"
else
  echo "!! Caddy 配置校验失败，已保留原配置：" >&2
  cat /tmp/aurora-caddy-validate.log >&2
  rm -f "$TMPFILE"
  exit 1
fi

# ---------- 4. 重启服务 ----------
echo "==> 重启 Caddy"
systemctl restart caddy
echo "==> 启动/重启认证中心（会同步刷新 data/seed.json 中的客户端回调地址与密钥）"
systemctl restart aurora-auth
for i in $(seq 1 40); do
  if curl -fsS -m 2 http://127.0.0.1:4000/healthz >/dev/null 2>&1; then break; fi
  sleep 0.5
done
if ! curl -fsS -m 2 http://127.0.0.1:4000/healthz >/dev/null 2>&1; then
  echo "!! 认证中心未就绪，最近日志：" >&2
  journalctl -u aurora-auth -n 30 --no-pager >&2 || true
  exit 1
fi
echo "==> 启动/重启示例应用"
systemctl restart aurora-rp
if [ -n "$TEST_HOST" ]; then
  echo "==> 启动/重启测试应用"
  systemctl restart aurora-test-app
fi
sleep 1

CHECK_SERVICES="caddy aurora-auth aurora-rp"
if [ -n "$TEST_HOST" ]; then CHECK_SERVICES="$CHECK_SERVICES aurora-test-app"; fi
for svc in $CHECK_SERVICES; do
  if ! systemctl is-active --quiet "$svc"; then
    echo "!! 服务未处于 active: $svc" >&2
    systemctl --no-pager status "$svc" >&2 || true
    exit 1
  fi
done
echo "==> systemd 服务均在运行: $CHECK_SERVICES"

# ---------- 5. 对外验证（等待 Caddy 完成 ACME 证书签发） ----------
if [ "${SKIP_VERIFY:-0}" != "1" ]; then
  echo "==> 验证公网 HTTPS（首次签发证书可能需要数秒）"
  ok=""
  for i in $(seq 1 45); do
    code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' "https://$AUTH_HOST/.well-known/openid-configuration" || true)"
    if [ "$code" = "200" ]; then ok=1; break; fi
    sleep 2
  done
  if [ -n "$ok" ]; then
    echo "==> 认证中心公网可用: https://$AUTH_HOST"
    echo "==> 示例应用公网地址: https://$RP_HOST/"
    if [ -n "$TEST_HOST" ]; then echo "==> 测试应用公网地址: https://$TEST_HOST/（首次访问可能需要几秒完成证书签发）"; fi
  else
    echo "!! 尚未能通过 https://$AUTH_HOST 访问（可能 DNS 未生效或证书尚未签发）" >&2
    echo "   1) 确认 dig +short $AUTH_HOST 指向本机公网 IP" >&2
    echo "   2) 确认安全组/防火墙放行 80 与 443" >&2
    echo "   3) 查看日志: journalctl -u caddy -n 50 --no-pager" >&2
    exit 2
  fi
fi

echo
echo "完成。常用操作："
echo "  systemctl status aurora-auth aurora-rp $([ -n "$TEST_HOST" ] && echo aurora-test-app) caddy"
echo "  journalctl -u aurora-auth -f"
echo "  curl -s https://$AUTH_HOST/healthz"
echo "  curl -s https://$AUTH_HOST/.well-known/openid-configuration"
