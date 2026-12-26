#!/usr/bin/env bash
# 更新已安装的 ip-lookup，可选配置 ipdata.co 代理；新版本起不来时自动回滚。
#
#   sudo deploy/update.sh                    编译当前代码并更新
#   sudo deploy/update.sh --ipdata           同时填写 IPDATA_URL / IPDATA_KEY
#   sudo deploy/update.sh --ipdata-url 地址  同上，地址直接给出，只需输入密钥
#   sudo deploy/update.sh --binary ./文件    使用已编译好的程序，服务器不需要 Go
#
# 密钥只从终端隐藏输入，不接受命令行参数，以免留在历史记录和进程列表里。
set -euo pipefail
umask 077

SERVICE=${SERVICE:-ip-lookup}
APP=${APP:-/opt/ip-lookup/ip-lookup}
ENV_FILE=${ENV_FILE:-/etc/ip-lookup.env}
WAIT=${WAIT:-90} # 启动时要载入离线库，小机器需要一些时间

die() { echo "错误：$*" >&2; exit 1; }
usage() { sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; }

ipdata=0 binary='' url=''
while [ $# -gt 0 ]; do
  case $1 in
    --ipdata) ipdata=1 ;;
    --ipdata-url) [ $# -ge 2 ] || die "--ipdata-url 需要地址"; ipdata=1 url=$2; shift ;;
    --binary) [ $# -ge 2 ] || die "--binary 需要文件路径"; binary=$2; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "未知参数 $1" ;;
  esac
  shift
done

[ "$(id -u)" = 0 ] || die "请用 sudo 运行"
command -v curl >/dev/null || die "需要 curl"
[ -f "$ENV_FILE" ] || die "没有找到 ${ENV_FILE}，请先按 README 完成首次安装"
[ -f "$APP" ] || die "没有找到 ${APP}，请先按 README 完成首次安装"

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# get NAME：读取环境文件里最后一次出现的值，去掉成对引号。
get() { sed -n "s/^$1=//p" "$ENV_FILE" | tail -n1 | tr -d '\r' | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"; }

if [ -n "$binary" ]; then
  [ -s "$binary" ] || die "文件不存在或为空：${binary}"
  cp -- "$binary" "$work/app"
else
  command -v go >/dev/null || die "没有找到 go；可在别处编译后用 --binary 指定"
  echo "编译中…"
  (cd "$root" && CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-s -w" -o "$work/app" ./cmd/ip-lookup)
fi

cp -p -- "$ENV_FILE" "$work/env.old"
if [ $ipdata = 1 ]; then
  if [ -z "$url" ]; then
    old=$(get IPDATA_URL)
    read -r -p "IPDATA_URL${old:+（回车保留 ${old}）}：" url
    url=${url:-$old}
  fi
  [[ $url =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$ ]] || die "地址必须是不带参数的 https 地址"
  read -r -s -p "IPDATA_KEY（输入不显示$([ -z "$(get IPDATA_KEY)" ] || echo '，回车保留原值')）：" key; echo
  key=${key:-$(get IPDATA_KEY)}
  [[ $key =~ ^[A-Za-z0-9._~+/=-]+$ ]] || die "密钥为空或含有不支持的字符"
  { grep -vE '^IPDATA_(URL|KEY)=' "$ENV_FILE" || true; printf 'IPDATA_URL=%s\nIPDATA_KEY=%s\n' "$url" "$key"; } >"$work/env.new"
fi

listen=$(get LISTEN); listen=${listen:-127.0.0.1:8990}
host=${listen%:*} port=${listen##*:}
case $host in ''|0.0.0.0|'[::]') host=127.0.0.1 ;; esac
base="http://$host:$port"

# put SRC DST：保留目标的属主和权限，经同目录临时文件一次替换。
put() {
  cp -- "$1" "$2.tmp"
  chown --reference="$2" "$2.tmp"; chmod --reference="$2" "$2.tmp"
  mv -f -- "$2.tmp" "$2"
}

healthy() {
  local end=$((SECONDS + WAIT))
  while [ $SECONDS -lt $end ]; do
    if curl -fsS -m 3 -o /dev/null "$base/api/ip" 2>/dev/null && systemctl is-active --quiet "$SERVICE"; then return 0; fi
    sleep 1
  done
  return 1
}

rollback() {
  trap 'rm -rf "$work"' EXIT
  echo "新版本没有正常启动，正在恢复…" >&2
  put "$APP.prev" "$APP"
  put "$work/env.old" "$ENV_FILE"
  systemctl restart "$SERVICE" || true
  if healthy; then die "已恢复到更新前的版本。原因见：journalctl -u $SERVICE -n 50"; fi
  die "恢复后仍未启动，请查看：journalctl -u $SERVICE -n 50"
}

cp -p -- "$APP" "$APP.prev"
trap 'rm -rf "$work"; echo "更新中断；旧版本保存在 $APP.prev" >&2' EXIT
put "$work/app" "$APP"
[ ! -f "$work/env.new" ] || put "$work/env.new" "$ENV_FILE"
echo "重启 ${SERVICE}…"
systemctl restart "$SERVICE" || rollback
healthy || rollback
trap 'rm -rf "$work"' EXIT
echo "服务已更新并正常运行（旧版本：${APP}.prev）"

# ipdata 出错不影响其他功能，因此只提示，不回滚。
if [ -n "$(get IPDATA_URL)" ] && [ -n "$(get IPDATA_KEY)" ]; then
  answer=$(curl -fsS -m 25 "$base/json/8.8.8.8" || true)
  part=$(grep -o '"name":"ipdata.co"[^}]*' <<<"$answer" | head -n1 || true)
  status=$(sed -n 's/.*"status":"\([^"]*\)".*/\1/p' <<<"$part")
  case $status in
    ok) echo "ipdata.co：正常" ;;
    quota) echo "ipdata.co：今日额度已用完，北京时间 8 点后恢复" ;;
    '') echo "ipdata.co：没有取得验证结果，请稍后查询 ${base}/json/8.8.8.8" >&2; exit 2 ;;
    *) echo "ipdata.co：$status $(sed -n 's/.*"error":"\([^"]*\)".*/\1/p' <<<"$part")" >&2; exit 2 ;;
  esac
fi
