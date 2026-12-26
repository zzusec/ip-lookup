#!/usr/bin/env bash
# 在 Mac / Linux 本机编译 ip-lookup，上传到服务器并更新。
#
#   bash deploy/remote.sh 用户@服务器                    只更新程序
#   bash deploy/remote.sh 用户@服务器 https://代理地址    同时配置 ipdata.co 代理
#
# 密钥在最后一步直接输入到服务器，不经过本机文件或命令行参数。
# 兼容 macOS 自带的 bash 3.2。
set -euo pipefail

die() { echo "错误：$*" >&2; exit 1; }
[ $# -ge 1 ] && [ $# -le 2 ] || { sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
host=$1 url=${2:-}
[[ $host =~ ^[A-Za-z0-9._@-]+$ && $host != -* ]] || die "服务器写法应为 用户@地址"
[ -z "$url" ] || [[ $url =~ ^https://[A-Za-z0-9.:/_~-]+$ ]] || die "代理地址必须是不带参数的 https 地址"
cd "$(dirname "$0")/.."

if ! command -v go >/dev/null; then
  command -v brew >/dev/null || die "本机没有 Go，请先安装：https://go.dev/dl/"
  read -r -p "本机没有 Go，用 Homebrew 安装？[y/N] " yes
  [ "$yes" = y ] || [ "$yes" = Y ] || die "已取消"
  brew install go
fi

# 路径要短：macOS 的套接字路径上限约 104 字符。
tmp=$(mktemp -d /tmp/ipl.XXXXXX)
remote=
run() { ssh -o ControlMaster=auto -o ControlPath="$tmp/s" -o ControlPersist=600 "$@"; }
cleanup() {
  [ -z "$remote" ] || run "$host" "rm -rf '$remote'" 2>/dev/null || true
  ssh -o ControlPath="$tmp/s" -O exit "$host" 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

echo "[1/4] 检查服务器 $host"
info=$(run "$host" 'uname -m; [ -f /opt/ip-lookup/ip-lookup ] && [ -f /etc/ip-lookup.env ] && echo installed; true') ||
  die "无法登录 ${host}，请检查地址、端口和 Tailscale"
case $(printf '%s\n' "$info" | head -n1) in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "不支持的服务器架构：$info" ;;
esac
case $info in *installed*) ;; *) die "这台服务器没有安装 ip-lookup（缺少 /opt/ip-lookup/ip-lookup 或 /etc/ip-lookup.env），没有做任何改动" ;; esac

echo "[2/4] 编译 linux/$arch"
GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$tmp/app" ./cmd/ip-lookup

echo "[3/4] 上传"
remote=$(run "$host" 'mktemp -d /tmp/ipl.XXXXXX')
[[ $remote =~ ^/tmp/ipl\.[A-Za-z0-9]+$ ]] || { remote=; die "服务器无法创建临时目录"; }
scp -q -o ControlPath="$tmp/s" "$tmp/app" deploy/update.sh "$host:$remote/"

echo "[4/4] 更新"
code=0
run -t "$host" "\$([ \$(id -u) = 0 ] || echo sudo) bash $remote/update.sh --binary $remote/app${url:+ --ipdata-url $url}" || code=$?
case $code in
  0) echo "完成" ;;
  2) die "程序已更新，但 ipdata.co 没有通过验证，见上面的提示；重新运行本脚本可再次填写密钥" ;;
  *) die "更新没有完成（代码 ${code}），见上面的提示" ;;
esac
