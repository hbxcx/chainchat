#!/bin/bash
# 公众版打包前，从给定 chainchat 目录物理剔除管理端专属代码：
#   - 后端 admin_api.py（管理员路由与更新包上传处理）
#   - 前端 web/admin.js（管理面板脚本）
#   - index.html 中对 admin.js 的 <script> 引用
# 管理员版不要调用本脚本。
# 用法： tools/strip_admin_public.sh <chainchat_dir>
set -e

CC="${1:?chainchat dir}"
[ -d "$CC" ] || { echo "!! 目录不存在: $CC"; exit 1; }

rm -f "$CC/admin_api.py"
rm -f "$CC/web/admin.js"

if [ -f "$CC/web/index.html" ]; then
  grep -v 'admin\.js' "$CC/web/index.html" > "$CC/web/index.html.tmp"
  mv "$CC/web/index.html.tmp" "$CC/web/index.html"
fi

echo "    已从 $CC 剔除管理端专属代码"
