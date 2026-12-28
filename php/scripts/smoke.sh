#!/usr/bin/env bash
# 轻量 HTTP 冒烟检查：bash scripts/smoke.sh [baseUrl]
set -euo pipefail
BASE="${1:-http://localhost:8095}"
fail=0
check() {
  local path="$1" expect="$2"
  local code
  code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "$BASE$path" || echo 000)
  if [ "$code" = "$expect" ]; then printf '  OK    %-42s %s\n' "$path" "$code";
  else printf '  FAIL  %-42s %s (期望 %s)\n' "$path" "$code" "$expect"; fail=1; fi
}
echo "冒烟检查：$BASE"
check / 200
check /login 200
check /register 200
check /forgot-password 200
check /captcha-api 200
check /healthz 200
check /.well-known/openid-configuration 200
check /oauth2/jwks 200
check /openapi.json 200
check /admin 302
echo
if [ "$fail" = "0" ]; then echo "全部通过"; else echo "存在失败项"; exit 1; fi
