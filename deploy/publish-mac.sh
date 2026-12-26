#!/usr/bin/env bash
# 在 Mac 上发布 ip-lookup。沿用本机的 SSH 配置。
set -euo pipefail
default_host=root@100.75.58.83
case ${1-} in
  -h|--help)
    echo "发布 ip-lookup：bash deploy/publish-mac.sh [用户@服务器 [https://代理地址]]"
    echo "仅检查服务器：bash deploy/publish-mac.sh --check [用户@服务器]"
    echo "默认目标：${default_host}"
    exit 0 ;;
  --check) if [ "$#" -eq 1 ]; then set -- --check "$default_host"; fi ;;
esac
if [ "$#" -eq 0 ]; then set -- "$default_host"; fi
script_dir=$(cd "$(dirname "$0")" && pwd)
exec bash "$script_dir/remote.sh" "$@"
