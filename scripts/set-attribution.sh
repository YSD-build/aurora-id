#!/usr/bin/env bash
# 把占位符 TARGET（原作者 GitHub 用户名）与原始仓库地址替换为你的信息。
# 用法: ./scripts/set-attribution.sh <github-user> [repo-name]
#   repo-name 默认 aurora-id
# 会更新: LICENSE、NOTICE、README.md、package.json、src/config.js、
#         示例应用 server.js、examples/test-app/README.md
set -euo pipefail

GH_USER="${1:-}"
REPO_NAME="${2:-aurora-id}"
if [ -z "$GH_USER" ]; then
  echo "用法: $0 <github-user> [repo-name]   （repo-name 默认 aurora-id）" >&2
  echo "示例: $0 alice my-oauth-demo" >&2
  exit 1
fi
if ! [[ "$GH_USER" =~ ^[A-Za-z0-9-]+$ ]]; then
  echo "GitHub 用户名格式不合法: $GH_USER" >&2
  exit 1
fi
if ! [[ "$REPO_NAME" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "仓库名格式不合法: $REPO_NAME" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OLD_URL="https://github.com/TARGET/aurora-id"
NEW_URL="https://github.com/${GH_USER}/${REPO_NAME}"
FILES=(
  LICENSE
  NOTICE
  README.md
  package.json
  src/config.js
  examples/test-app/server.js
  examples/test-app/README.md
  examples/rp-demo/server.js
  deploy/README.md
)

for rel in "${FILES[@]}"; do
  file="$ROOT/$rel"
  [ -f "$file" ] || continue
  sed -i -e "s|${OLD_URL}|${NEW_URL}|g" "$file"
  sed -i -e "s|github\.com/TARGET/aurora-id|github.com/${GH_USER}/${REPO_NAME}|g" "$file"
  sed -i -e "s|\\bTARGET\\b|${GH_USER}|g" "$file"
  echo "  已更新 $rel"
done

echo
echo "署名占位符已替换：原作者 ${GH_USER}，仓库 ${NEW_URL}"
echo "（如之前修改过 ${OLD_URL} 之外的引用，请再检查一遍 README 与 LICENSE）"
echo
echo "下一步："
echo "  1) git add -A && git commit -m 'chore: set project attribution'"
echo "  2) 在 GitHub 创建仓库 ${REPO_NAME} 后："
echo "     git remote add origin git@github.com:${GH_USER}/${REPO_NAME}.git"
echo "     git push -u origin main"
