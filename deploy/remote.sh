#!/usr/bin/env bash
# 在 Mac / Linux 本机编译 ip-lookup，上传到服务器并更新。
#
#   bash deploy/remote.sh --check 用户@服务器             仅检查服务器
#   bash deploy/remote.sh 用户@服务器                     更新指定服务器
#   bash deploy/remote.sh 用户@服务器 https://代理地址     同时配置 ipdata.co 代理
#
# 密钥在最后一步直接输入到服务器，不经过本机文件或命令行参数。
# 兼容 macOS 自带的 bash 3.2。
set -euo pipefail

die() { echo "错误：$*" >&2; exit 1; }
usage() { sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; }
check=0
case ${1-} in
  -h|--help) usage; exit 0 ;;
  --check) check=1; shift; [ "$#" -eq 1 ] || { usage >&2; exit 1; } ;;
esac
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || { usage >&2; exit 1; }
host=$1 url=${2:-}
[[ $host =~ ^([A-Za-z0-9._-]+@)?[A-Za-z0-9._-]+$ && $host != -* ]] || die "服务器写法应为 用户@地址"
[ -z "$url" ] || [[ $url =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$ ]] || die "代理地址必须是不带参数的 https 地址"
cd "$(dirname "$0")/.."

# 路径要短：macOS 的套接字路径上限约 104 字符。
tmp=$(mktemp -d /tmp/ipl.XXXXXX)
remote=
run() { ssh -o ConnectTimeout=10 -o ControlMaster=auto -o ControlPath="$tmp/s" -o ControlPersist=600 "$@"; }
cleanup() {
  [ -z "$remote" ] || run "$host" "rm -rf '$remote'" 2>/dev/null || true
  ssh -o ControlPath="$tmp/s" -O exit "$host" 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

echo "检查 ip-lookup 服务器 $host"
info=$(run "$host" '
  for file in /opt/ip-lookup/ip-lookup /etc/ip-lookup.env; do
    [ -f "$file" ] || { echo "缺少 ${file}，请核对目标或先完成首次安装" >&2; exit 1; }
  done
  [ "$(systemctl show -p LoadState --value ip-lookup.service)" = loaded ] ||
    { echo "未能加载 ip-lookup.service" >&2; exit 1; }
  command -v curl >/dev/null || { echo "服务器缺少 curl" >&2; exit 1; }
  uname -sm
') || {
  [ "$?" -ne 255 ] || die "无法登录 ${host}，请检查地址、端口和 Tailscale"
  die "服务器检查未通过，未上传或更新程序"
}
case $info in
  "Linux x86_64"|"Linux amd64") arch=amd64 ;;
  "Linux aarch64"|"Linux arm64") arch=arm64 ;;
  *) die "不支持的服务器系统或架构：${info}" ;;
esac
echo "[1/4] 检查通过：${host}，linux/${arch}，ip-lookup.service"
if [ "$check" = 1 ]; then echo "仅检查，未上传或重启服务"; exit 0; fi

if ! command -v go >/dev/null; then
  command -v brew >/dev/null || die "本机没有 Go，请先安装：https://go.dev/dl/"
  read -r -p "本机没有 Go，用 Homebrew 安装？[y/N] " yes
  [ "$yes" = y ] || [ "$yes" = Y ] || die "已取消"
  brew install go
fi

echo "[2/4] 编译 linux/$arch"
GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$tmp/app" ./cmd/ip-lookup

echo "[3/4] 上传"
staging=$(run "$host" 'mktemp -d /tmp/ipl.XXXXXX')
[[ $staging =~ ^/tmp/ipl\.[A-Za-z0-9]+$ ]] || die "服务器无法创建临时目录"
remote=$staging
scp -q -o ControlPath="$tmp/s" "$tmp/app" deploy/update.sh "$host:$remote/"

echo "[4/4] 更新"
code=0
run -t "$host" "\$([ \$(id -u) = 0 ] || echo sudo) bash $remote/update.sh --binary $remote/app${url:+ --ipdata-url $url}" || code=$?
case $code in
  0) echo "ip-lookup 发布成功：${host}（linux/${arch}）" ;;
  2) die "程序已更新，但 ipdata.co 没有通过验证，见上面的提示；重新运行本脚本可再次填写密钥" ;;
  *) die "更新没有完成（代码 ${code}），见上面的提示" ;;
esac
