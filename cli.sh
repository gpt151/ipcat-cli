#!/usr/bin/env bash
# ============================================================================
#  IPCat · 服务器网络体检报告  v5.1
#
#  单文件 bash，跨 Linux 发行版；只需要 curl 或 wget 之一。
#  不依赖 python3 / jq / bc；dig / host / getent / nc / timeout 有则增强、没有自动降级。
#
#    curl -sL https://ipcat.bid/cli.sh | bash
#    curl -sL https://ipcat.bid/cli.sh | bash -s -- --brief 1.1.1.1
#    curl -sL https://ipcat.bid/cli.sh -o ipcat.sh && bash ipcat.sh --demo
#
#  体检结束后会自动生成一份 30 天有效的在线报告短链（https://ipcat.bid/r/xxxx），
#  可直接发给群友 / 贴到论坛求助；IP 默认打码，-f 可显示完整 IP，--no-share 可关闭上传。
#
#  IP 归属 / ASN / 网络类型 / 纯净度：来自 IPCat 开放 API（只读、免注册、免密钥）
#      GET https://ipcat.bid/openapi.php?action=ping | info | ip[&ip=x.x.x.x]
#  流媒体 / AI / 邮局 / DNSBL / 网络质量：由本机直接探测。
#  广告：从 adfeed.php 拉取（--no-ad 关闭）。
# ============================================================================

if [ -z "${BASH_VERSION:-}" ]; then
    echo "请用 bash 运行：curl -sL https://ipcat.bid/cli.sh | bash" >&2
    exit 1
fi

set -u

VERSION="5.1"
BASE="${IPCAT_BASE:-https://ipcat.bid}"
API_KEY="${IPCAT_KEY:-}"
TARGET_IP=""
TIMEOUT=10
REPORT_TIMEOUT=30
SVC_TIMEOUT=8
NO_AD=0; AS_JSON=0; RAW=0; BRIEF=0; FAST=0; DEEP=0; DEMO=0; QUIET=0; FULL_IP=0; SHARE_REQ=""
SHARE_STATE="off"; SHARE_URL=""; SHARE_ID=""; SHARE_ERR=""; SHARE_MASKED=1
FORCE_COLOR=0; FORCE_NO_COLOR=0; FAMILY=""; MINI=""
NL=$'\n'; TAB=$'\t'

usage() {
    cat <<'EOF'
IPCat 服务器网络体检报告 v5.1

用法: bash ipcat.sh [选项] [IP]

  [IP]                检测指定 IP（省略则检测本机出口 IP；指定 IP 时只做归属/风险/DNSBL，
                      不做本机流媒体与邮局探测——那些只对本机出口有意义）
  --ip IP             同上
  --base URL          指定站点（默认 https://ipcat.bid，或环境变量 IPCAT_BASE）
  --key KEY           付费 API Key（或环境变量 IPCAT_KEY），按额度包计费、无 2 次/分钟限制
  -4, --ipv4          强制用 IPv4 出口访问（检测 v4 出口）
  -6, --ipv6          强制用 IPv6 出口访问（检测 v6 出口）
  --json              JSON 输出（含 api 原始响应 / system / services / mail / latency）
  --raw               只输出开放 API 的原始 JSON，不做其它检测
  --ping              调用 action=ping 并列出字段（服务探活）
  --info              调用 action=info 并列出字段（接口清单与限流额度）
  --demo              离线示例数据，预览报告样式
  --brief, -b         精简报告（基础 / 风险 / 解锁 / 邮局）
  --fast              跳过流媒体、AI 与邮局检测
  --deep              深度：更多 DNSBL、IPv6 / 多点延迟、465/587 出站、时钟偏差
  -f, --full-ip       显示完整 IP（默认中间打码）
  --share             生成在线可分享报告并输出短链（文本模式默认开启；--json 默认关闭）
  --no-share          不上传在线报告（或环境变量 IPCAT_NO_SHARE=1）
  --no-ad             不显示广告
  --no-color          关闭颜色（NO_COLOR 亦可）
  --color             强制彩色
  --services-timeout N  单个解锁检测超时秒数（默认 8）
  --quiet, -q         不显示进度
  -h, --help          帮助
  -v, --version       版本

报告分七段：
  一、基础信息      出口 IP / ASN / 组织 / 位置 / 时区 / 多源一致性
  二、IP 类型属性   各数据源的用途类型与 ASN 逐项对照
  三、风险评分      纯净度、风险分、风险标记、DNSBL、置信度
  四、风险因子      代理 / VPN / Tor / 机房 / 地区 逐库对照
  五、流媒体与 AI   Netflix / Disney+ / YouTube / Prime / TikTok / Reddit
                    + ChatGPT / Claude / Gemini / Copilot / Perplexity
  六、邮局连通性    本地 25 端口、出站 25(/465/587)、远端 MX、DNSBL 黑名单
  七、本机环境      发行版 / 内核 / CPU / 内存 / 磁盘 / 网卡 / DNS / 协议栈 / 延迟

在线报告：文本模式下默认把体检摘要上传生成 https://ipcat.bid/r/<id> 短链（保留 30 天），
显示在报告末尾的「在线报告」一栏；IP 默认打码不会公开完整地址，加 -f 才会显示完整 IP。
自动化场景（--json）默认不上传，需要时显式加 --share；不需要时用 --no-share 或 IPCAT_NO_SHARE=1。

开放 API 限流：ip（免费）2 次/分钟/IP；ping、info 120 次/分钟/IP。
触发 429 时脚本会自动回退到最近一次缓存结果（如有），并提示等待时间。

说明：流媒体与 AI 检测的是出口 IP 的地区判定与页面可达性，不等于账号可登录
或内容可播放；“受限”多为目标站点对机房 IP 的风控，而非完全不可用。
EOF
}

# ---------------------------------------------------------------- 参数
parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --base)               BASE="${2:-}"; shift 2 2>/dev/null || shift ;;
            --base=*)             BASE="${1#*=}"; shift ;;
            --ip)                 TARGET_IP="${2:-}"; shift 2 2>/dev/null || shift ;;
            --ip=*)               TARGET_IP="${1#*=}"; shift ;;
            --key)                API_KEY="${2:-}"; shift 2 2>/dev/null || shift ;;
            --key=*)              API_KEY="${1#*=}"; shift ;;
            -4|--ipv4)            FAMILY="-4"; shift ;;
            -6|--ipv6)            FAMILY="-6"; shift ;;
            --json)               AS_JSON=1; shift ;;
            --raw)                RAW=1; shift ;;
            --ping)               MINI="ping"; shift ;;
            --info)               MINI="info"; shift ;;
            --demo)               DEMO=1; shift ;;
            --brief|-b)           BRIEF=1; shift ;;
            --fast)               FAST=1; shift ;;
            --deep)               DEEP=1; shift ;;
            -f|--full-ip)         FULL_IP=1; shift ;;
            --no-ad)              NO_AD=1; shift ;;
            --share)              SHARE_REQ=1; shift ;;
            --no-share)           SHARE_REQ=0; shift ;;
            --quiet|-q)           QUIET=1; shift ;;
            --color)              FORCE_COLOR=1; shift ;;
            --no-color)           FORCE_NO_COLOR=1; shift ;;
            --services-timeout)   SVC_TIMEOUT="${2:-8}"; shift 2 2>/dev/null || shift ;;
            --services-timeout=*) SVC_TIMEOUT="${1#*=}"; shift ;;
            -h|--help)            usage; exit 0 ;;
            -v|--version)         echo "IPCat server report $VERSION"; exit 0 ;;
            -*)                   echo "未知参数：$1（--help 查看用法）" >&2; exit 2 ;;
            *)                    TARGET_IP="$1"; shift ;;
        esac
    done
    BASE="${BASE%/}"
    case "$SVC_TIMEOUT" in ''|*[!0-9]*) SVC_TIMEOUT=8 ;; esac
    if [ -n "$TARGET_IP" ]; then
        case "$TARGET_IP" in
            *:*) [[ "$TARGET_IP" =~ ^[0-9A-Fa-f:.]+$ ]] || { echo "IP 格式不合法：$TARGET_IP" >&2; exit 2; } ;;
            *)   [[ "$TARGET_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || { echo "IP 格式不合法：$TARGET_IP" >&2; exit 2; } ;;
        esac
    fi
}

# ---------------------------------------------------------------- 颜色
R=""; B=""; D=""; U=""
FG_RED=""; FG_GREEN=""; FG_YELLOW=""; FG_BLUE=""; FG_CYAN=""; FG_WHITE=""; FG_GRAY=""
BG_RED=""; BG_GREEN=""; BG_YELLOW=""; BG_CYAN=""
setup_color() {
    local use=0
    if [ "$AS_JSON" = 0 ] && [ "$RAW" = 0 ] && [ "$FORCE_NO_COLOR" = 0 ] && [ -z "${NO_COLOR:-}" ]; then
        if [ "$FORCE_COLOR" = 1 ] || { [ -t 1 ] && [ "${TERM:-dumb}" != "dumb" ]; }; then use=1; fi
    fi
    if [ "$use" = 1 ]; then
        R=$'\033[0m'; B=$'\033[1m'; D=$'\033[2m'; U=$'\033[4m'
        FG_RED=$'\033[31m'; FG_GREEN=$'\033[32m'; FG_YELLOW=$'\033[33m'; FG_BLUE=$'\033[34m'
        FG_CYAN=$'\033[36m'; FG_WHITE=$'\033[37m'; FG_GRAY=$'\033[90m'
        BG_RED=$'\033[41m'; BG_GREEN=$'\033[42m'; BG_YELLOW=$'\033[43m'; BG_CYAN=$'\033[46m'
    fi
}

# ---------------------------------------------------------------- 文本工具
# 全部走全局变量，避免在渲染循环里反复 fork 子进程
CALC_W=0
calc_w() { # 估算显示宽度：ASCII=1，3 字节 CJK=2
    local LC_ALL=C
    local s="$1" all ascii non
    all=${#s}
    ascii=${s//[^ -~]/}
    non=$((all - ${#ascii}))
    CALC_W=$(( ${#ascii} + (non / 3) * 2 + (non % 3 == 2 ? 1 : 0) ))
}
pad_r() { local s="$1" w="$2" n; calc_w "$s"; n=$((w - CALC_W)); [ "$n" -lt 0 ] && n=0; printf '%s%*s' "$s" "$n" ''; }
center_c() { # 颜色 文本 宽度
    local col="$1" s="$2" w="$3" n l
    calc_w "$s"; n=$((w - CALC_W)); [ "$n" -lt 0 ] && n=0; l=$((n / 2))
    printf '%*s%s%s%s%*s' "$l" '' "$col" "$s" "$R" $((n - l)) ''
}
cellp() { # 定宽徽章：$1 背景色（空=无） $2 文本 $3 宽度
    local col="$1" txt="$2" w="${3:-9}" n l r
    calc_w "$txt"
    n=$((w - CALC_W)); [ "$n" -lt 0 ] && n=0
    l=$((n / 2)); r=$((n - l))
    if [ -n "$col" ]; then
        printf '%s%s%*s%s%*s%s' "$col" "$B$FG_WHITE" "$l" '' "$txt" "$r" '' "$R"
    else
        printf '%*s%s%*s' "$l" '' "$txt" "$r" ''
    fi
}
barp() { # value max width color
    local v="$1" m="${2:-100}" w="${3:-26}" col="$4" filled i on="" off=""
    [ "$m" -le 0 ] && m=1
    filled=$((v * w / m)); [ "$filled" -gt "$w" ] && filled=$w; [ "$filled" -lt 0 ] && filled=0
    i=0; while [ "$i" -lt "$filled" ]; do on="$on="; i=$((i + 1)); done
    i=$filled; while [ "$i" -lt "$w" ]; do off="$off."; i=$((i + 1)); done
    printf '%s%s%s%s%s%s' "$col" "$on" "$R" "$FG_GRAY" "$off" "$R"
}
repeat() { local c="$1" n="$2" s="" i=0; while [ "$i" -lt "$n" ]; do s="$s$c"; i=$((i + 1)); done; printf '%s' "$s"; }
hline() { printf '%s\n' "$(repeat "${1:-#}" "${2:-72}")"; }
json_esc() { printf '%s' "${1:-}" | tr '\n\r\t' '   ' | tr -d '\000-\010\013\014\016-\037' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
to_upper() { printf '%s' "$1" | tr 'a-z' 'A-Z'; }
to_lower() { printf '%s' "$1" | tr 'A-Z' 'a-z'; }
truthy() { case "$1" in true|True|TRUE|1|yes|Yes|YES|y|Y) return 0 ;; esac; return 1; }

# ---------------------------------------------------------------- 环境与 HTTP
HAS_CURL=0; HAS_WGET=0; HAS_NC=0; HAS_DIG=0; HAS_HOST=0; HAS_TIMEOUT=0; HAS_GETENT=0
detect_tools() {
    command -v curl    >/dev/null 2>&1 && HAS_CURL=1
    command -v wget    >/dev/null 2>&1 && HAS_WGET=1
    command -v nc      >/dev/null 2>&1 && HAS_NC=1
    command -v dig     >/dev/null 2>&1 && HAS_DIG=1
    command -v host    >/dev/null 2>&1 && HAS_HOST=1
    command -v timeout >/dev/null 2>&1 && HAS_TIMEOUT=1
    command -v getent  >/dev/null 2>&1 && HAS_GETENT=1
    if [ "$HAS_CURL" = 0 ] && [ "$HAS_WGET" = 0 ] && [ "$DEMO" = 0 ]; then
        echo "需要 curl 或 wget 其中之一，请先安装：apt install curl / yum install curl / apk add curl" >&2
        exit 1
    fi
}

cu() { curl $FAMILY "$@"; }   # 统一带上 -4/-6

fetch() { # url [timeout]
    local url="$1" t="${2:-$TIMEOUT}"
    if [ "$HAS_CURL" = 1 ]; then
        cu -fsSL --max-time "$t" -A "IPCat-CLI/$VERSION" "$url" 2>/dev/null
    else
        wget -q -T "$t" $FAMILY -O - "$url" 2>/dev/null
    fi
}
http_code() { # url timeout [curl 额外参数...]
    local url="$1" t="${2:-$TIMEOUT}"
    shift 2 2>/dev/null || shift 1
    cu -sL -o /dev/null -w '%{http_code}' --max-time "$t" "$@" "$url" 2>/dev/null
}

TMPD=""
init_tmp() {
    TMPD=$(mktemp -d 2>/dev/null || true)
    if [ -z "$TMPD" ]; then TMPD="./.ipcat.$$"; mkdir -p "$TMPD" 2>/dev/null || TMPD="."; fi
    trap 'rm -rf "$TMPD" 2>/dev/null' EXIT INT TERM
}

# API 调用：结果放 API_BODY / API_CODE / API_RETRY（Retry-After 秒）
API_BODY=""; API_CODE=""; API_RETRY=""
api_call() { # url
    local url="$1" hdr="$TMPD/hdr" out
    local -a extra=()
    API_BODY=""; API_CODE=""; API_RETRY=""
    [ -n "$API_KEY" ] && extra=(-H "X-API-Key: $API_KEY" -H "Authorization: Bearer $API_KEY")
    if [ "$HAS_CURL" = 1 ]; then
        out=$(cu -sL --max-time "$REPORT_TIMEOUT" -A "IPCat-CLI/$VERSION" -H 'Accept: application/json' \
            ${extra[@]+"${extra[@]}"} -D "$hdr" -w "${NL}%{http_code}" "$url" 2>/dev/null)
        API_CODE=$(printf '%s' "$out" | tail -n1 | tr -d '\r')
        API_BODY=$(printf '%s' "$out" | sed '$d')
        API_RETRY=$(grep -i '^retry-after:' "$hdr" 2>/dev/null | tail -1 | tr -d '\r' | awk '{print $2}')
    else
        local -a wh=()
        [ -n "$API_KEY" ] && wh=(--header="X-API-Key: $API_KEY")
        API_BODY=$(wget -q -T "$REPORT_TIMEOUT" $FAMILY --header='Accept: application/json' \
            ${wh[@]+"${wh[@]}"} -O - "$url" 2>/dev/null)
        case "$API_BODY" in "{"*) API_CODE=200 ;; *) API_CODE=000 ;; esac
    fi
    case "$API_CODE" in ''|*[!0-9]*) API_CODE=000 ;; esac
}

# ---------------------------------------------------------------- JSON 解析（纯 awk，无 jq / python）
# 把任意 JSON 摊平成 “路径<TAB>值” 行：data.geo.city / data.sources.0.name ；支持 \uXXXX 与代理对
json_flat() {
    LC_ALL=C awk '
function ws(  c){while(P<=N){c=substr(S,P,1);if(c==" "||c=="\n"||c=="\t"||c=="\r")P++;else break}}
function hex(s,  i,d,n){s=tolower(s);n=0;for(i=1;i<=length(s);i++){d=index("0123456789abcdef",substr(s,i,1))-1;if(d<0)d=0;n=n*16+d}return n}
function u8(cp){
  if(cp<32)return " ";
  if(cp<128)return sprintf("%c",cp);
  if(cp<2048)return sprintf("%c%c",192+int(cp/64),128+cp%64);
  if(cp<65536)return sprintf("%c%c%c",224+int(cp/4096),128+int(cp/64)%64,128+cp%64);
  return sprintf("%c%c%c%c",240+int(cp/262144),128+int(cp/4096)%64,128+int(cp/64)%64,128+cp%64)}
function pstr(  r,c,e,cp,lo){
  P++;r="";
  while(P<=N){c=substr(S,P,1);
    if(c=="\""){P++;return r}
    if(c=="\\"){e=substr(S,P+1,1);P+=2;
      if(e=="n"||e=="r"||e=="t")r=r " ";
      else if(e=="u"){cp=hex(substr(S,P,4));P+=4;
        if(cp>=55296&&cp<56320&&substr(S,P,2)=="\\u"){lo=hex(substr(S,P+2,4));if(lo>=56320&&lo<57344){cp=65536+(cp-55296)*1024+(lo-56320);P+=6}}
        r=r u8(cp)}
      else r=r e}
    else{if(c=="\t")c=" ";r=r c;P++}}
  return r}
function pval(path,  c,k,i,tok,v){
  ws();c=substr(S,P,1);
  if(c=="{"){P++;ws();if(substr(S,P,1)=="}"){P++;return}
    while(P<=N){ws();k=pstr();ws();P++;pval((path==""?k:path "." k));ws();c=substr(S,P,1);P++;if(c=="}")return}}
  else if(c=="["){P++;ws();i=0;if(substr(S,P,1)=="]"){P++;return}
    while(P<=N){pval(path "." i);i++;ws();c=substr(S,P,1);P++;if(c=="]")return}}
  else if(c=="\""){v=pstr();print path "\t" v}
  else{tok="";while(P<=N){c=substr(S,P,1);if(c==","||c=="}"||c=="]"||c==" "||c=="\n"||c=="\r"||c=="\t")break;tok=tok c;P++}print path "\t" tok}}
{S=S $0 "\n"}
END{N=length(S);P=1;pval("")}'
}

J=""; JV=""
load_json() { J="$NL$(printf '%s' "$1" | json_flat)$NL"; }
jg() { # 精确路径取值（不 fork）；空值/null 视为不存在
    local rest
    JV=""
    rest="${J#*"$NL$1$TAB"}"
    [ "$rest" = "$J" ] && return 1
    JV="${rest%%"$NL"*}"; JV="${JV%$'\r'}"
    case "$JV" in null|NULL|None) JV="" ;; esac
    [ -n "$JV" ]
}
jf() { # 依次尝试候选路径（先 data. 前缀，再裸路径）
    local k
    for k in "$@"; do jg "data.$k" && return 0; done
    for k in "$@"; do jg "$k" && return 0; done
    JV=""; return 1
}
jl() { # 取标量，或把数组 / 对象下的所有值用 “ · ” 连接
    local k
    for k in "$@"; do
        jg "data.$k" && return 0
        JV=$(printf '%s' "$J" | awk -F'\t' -v p="data.$k." 'index($1,p)==1 && $2!="" && $2!="null"{printf "%s%s",(n++?" · ":""),$2}')
        [ -n "$JV" ] && return 0
    done
    JV=""; return 1
}
FLAG="no"
getflag() { # 候选路径任一为真 => FLAG=yes
    local k
    FLAG="no"
    for k in "$@"; do
        if jf "$k" && truthy "$JV"; then FLAG="yes"; return 0; fi
    done
    return 1
}
ASNV=""
norm_asn() {
    local a="$1"
    case "$a" in
        AS[0-9]*|as[0-9]*|As[0-9]*) a="AS${a#??}" ;;
        ''|*[!0-9]*) ;;
        *) a="AS$a" ;;
    esac
    ASNV="$a"
}

# ================================================================ 报告字段
R_IP=""; R_FAMILY=""; R_MODE=""; R_SRC_LABEL=""
R_CC=""; R_COUNTRY=""; R_REGION=""; R_CITY=""; R_POSTAL=""; R_TZ=""; R_LAT=""; R_LON=""; R_GEOSRC=""
R_ASN=""; R_ORG=""; R_ISP=""; R_DOMAIN=""; R_USAGE=""
R_HOSTING="no"; R_MOBILE="no"; R_PROXY="no"; R_VPN="no"; R_TOR="no"; R_RELAY="no"
R_INDEX=""; R_SAFETY=""; R_SCORE=""; R_LEVEL=""; R_LEVELTEXT=""; R_VERDICT=""; R_CONF=""; R_RDNS=""
R_DNSBL_HITS=""; R_ABUSE=""; R_FACTORS=""; R_USECASES=""; R_WARN=""; R_API_VER=""
LOCAL_SCORE=0
SRC_N=0; SRC_SYN=0; OKIDX=""; OK_TOTAL=0
SN=""; SCC=""; SASN=""; STYPE=""; SOK=""; SFLAGS=""; SCITY=""; SREGION=""
API_STATE="none"; API_ERR=""; API_FROM_CACHE=""

reset_lists() { SN="$NL"; SCC="$NL"; SASN="$NL"; STYPE="$NL"; SOK="$NL"; SFLAGS="$NL"; SCITY="$NL"; SREGION="$NL"; }
reset_lists
SVC_STATUS="$NL"; SVC_REGION="$NL"; SVC_NOTE="$NL"; SVC_MODE="$NL"

LRV=""
lr() { # lr "列表" 序号  → LRV（不 fork）
    local rest
    LRV=""
    rest="${1#*"$NL$2="}"
    [ "$rest" = "$1" ] && return 1
    LRV="${rest%%"$NL"*}"
    return 0
}
CNT=0
cnt() { # cnt "列表" 值 → CNT
    local rest="$1" n=0
    while :; do
        case "$rest" in
            *"=$2$NL"*) rest="${rest#*"=$2$NL"}"; n=$((n + 1)) ;;
            *) break ;;
        esac
    done
    CNT=$n
}

# 多源表：自动识别 data.sources / providers / results … 下按序号或按名称分组的子对象
SRC_AWK='
function g(seg,list,  a,n,i){n=split(list,a,",");for(i=1;i<=n;i++)if(((seg,a[i]) in lv)&&lv[seg,a[i]]!="")return lv[seg,a[i]];return ""}
function tr_(v){v=tolower(v);return (v=="true"||v=="1"||v=="yes"||v=="y")}
index($1,pfx)==1{
  rest=substr($1,length(pfx)+1);i=index(rest,".");if(i==0)next
  seg=substr(rest,1,i-1);f=substr(rest,i+1)
  if(!(seg in seen)){seen[seg]=1;ord[++n]=seg}
  if(f ~ /^flags\.[0-9]+$/)fl[seg]=fl[seg] " " tolower($2)
  m=split(f,pp,".");leaf=tolower(pp[m]);sub(/^is_/,"",leaf)
  if(!((seg,leaf) in lv))lv[seg,leaf]=$2}
END{
  for(k=1;k<=n;k++){s=ord[k]
    name=g(s,"name,source,provider,label,db,database");if(name=="")name=s
    cc=g(s,"country_code,cc,countrycode,iso_code,iso");if(cc==""){c=g(s,"country");if(length(c)==2)cc=toupper(c)}
    asn=g(s,"asn,as,asn_number,as_number");typ=g(s,"type,usage_type,usage,net_type,connection_type")
    region=g(s,"region,state,province");city=g(s,"city")
    st=tolower(g(s,"ok,success,status,available"))
    if(st=="false"||st=="0"||st=="error"||st=="fail"||st=="failed"||st=="timeout")ok="fail"
    else if(cc!=""||asn!=""||typ!=""||st!="")ok="ok";else ok="fail"
    flg=fl[s]
    if(tr_(g(s,"proxy")))flg=flg " proxy"
    if(tr_(g(s,"vpn")))flg=flg " vpn"
    if(tr_(g(s,"tor")))flg=flg " tor"
    if(tr_(g(s,"relay")))flg=flg " relay"
    if(tr_(g(s,"hosting"))||tr_(g(s,"datacenter"))||tr_(g(s,"idc")))flg=flg " hosting"
    gsub(/datacenter|idc/,"hosting",flg)
    gsub(/\|/,"/",name);gsub(/\|/,"/",typ);gsub(/\|/,"/",asn);gsub(/\|/,"/",city);gsub(/\|/,"/",region)
    print k "|" name "|" cc "|" region "|" city "|" asn "|" typ "|" ok "|" flg}}'

extract_sources() {
    local p idx name cc region city asn typ okv flg
    SRC_N=0; reset_lists
    for p in data.sources data.providers data.results data.databases data.dbs data.geo.sources data.compare data.details data.checks; do
        case "$J" in *"$NL$p."*) ;; *) continue ;; esac
        while IFS='|' read -r idx name cc region city asn typ okv flg; do
            [ -z "$idx" ] && continue
            SN="$SN$idx=$name$NL"; SCC="$SCC$idx=$cc$NL"; SREGION="$SREGION$idx=$region$NL"
            SCITY="$SCITY$idx=$city$NL"; SASN="$SASN$idx=$asn$NL"; STYPE="$STYPE$idx=$typ$NL"
            SOK="$SOK$idx=$okv$NL"; SFLAGS="$SFLAGS$idx=${flg# }$NL"
            SRC_N=$idx
        done <<EOF
$(printf '%s' "$J" | awk -F'\t' -v pfx="$p." "$SRC_AWK")
EOF
        [ "$SRC_N" -gt 0 ] && break
    done
}

active_flags() { # 汇总标记 → AFLAGS（proxy vpn tor relay hosting）
    AFLAGS=""
    [ "$R_PROXY" = yes ] && AFLAGS="$AFLAGS proxy"
    [ "$R_VPN" = yes ] && AFLAGS="$AFLAGS vpn"
    [ "$R_TOR" = yes ] && AFLAGS="$AFLAGS tor"
    [ "$R_RELAY" = yes ] && AFLAGS="$AFLAGS relay"
    [ "$R_HOSTING" = yes ] && AFLAGS="$AFLAGS hosting"
    AFLAGS="${AFLAGS# }"
}
AFLAGS=""

parse_api() {
    local raw tok rest l
    jf client.ip ip target_ip query.ip;                                     R_IP="$JV"
    jf client.family family ip_version;                                     R_FAMILY="$JV"
    jf mode;                                                                R_MODE="$JV"
    jf geo.country_code geo.countryCode geo.cc geo.country_iso geo.iso_code country_code; R_CC="$(to_upper "$JV")"
    jf geo.country geo.country_name country;                                R_COUNTRY="$JV"
    case "$R_COUNTRY" in [A-Za-z][A-Za-z]) [ -z "$R_CC" ] && R_CC="$(to_upper "$R_COUNTRY")"; R_COUNTRY="" ;; esac
    jf geo.region geo.region_name geo.state geo.province;                   R_REGION="$JV"
    jf geo.city;                                                            R_CITY="$JV"
    jf geo.postal geo.zip geo.postal_code geo.zipcode;                      R_POSTAL="$JV"
    jf geo.timezone geo.tz geo.time_zone;                                   R_TZ="$JV"
    jf geo.latitude geo.lat location.lat location.latitude;                 R_LAT="$JV"
    jf geo.longitude geo.lon geo.lng location.lon location.lng location.longitude; R_LON="$JV"
    jf geo.source geo.provider source;                                      R_GEOSRC="$JV"

    jf network.asn geo.asn asn network.as;                                  raw="$JV"
    tok="${raw%% *}"; rest="${raw#"$tok"}"; rest="${rest# }"
    norm_asn "$tok"; R_ASN="$ASNV"
    jf network.asn_org network.org network.organization network.as_name geo.org geo.asn_org; R_ORG="$JV"
    [ -z "$R_ORG" ] && R_ORG="$rest"
    jf network.isp geo.isp isp;                                             R_ISP="$JV"
    jf network.domain domain;                                               R_DOMAIN="$JV"
    jf network.type network.usage_type network.usage type;                 R_USAGE="$JV"

    jf privacy.ipcat_index privacy.purity privacy.purity_score privacy.clean_score purity ipcat_index; R_INDEX="${JV%%.*}"
    jf privacy.safety_score;                                                R_SAFETY="${JV%%.*}"
    jf privacy.score privacy.risk_score risk_score;                         R_SCORE="${JV%%.*}"
    jf privacy.level privacy.risk_level;                                    R_LEVEL="$JV"
    jf privacy.level_text privacy.risk_text;                                R_LEVELTEXT="$JV"
    jf privacy.verdict privacy.summary;                                     R_VERDICT="$JV"
    jf privacy.confidence;                                                  R_CONF="$JV"
    jf privacy.rdns network.rdns rdns network.ptr ptr;                      R_RDNS="$JV"
    jf privacy.dnsbl_hits dnsbl_hits;                                       R_DNSBL_HITS="$JV"
    jf privacy.abuse privacy.abuse_score abuse.score;                       R_ABUSE="$JV"
    jl privacy.use_cases use_cases;                                         R_USECASES="$JV"
    jl privacy.factors factors;                                             R_FACTORS="$JV"
    jl warnings warning;                                                    R_WARN="$JV"
    jf version;                                                             R_API_VER="$JV"

    if [ -z "$R_LEVELTEXT" ]; then
        case "$R_LEVEL" in
            low|Low) R_LEVELTEXT="低风险" ;; medium|mid|Medium) R_LEVELTEXT="中风险" ;;
            high|High) R_LEVELTEXT="高风险" ;; *) R_LEVELTEXT="$R_LEVEL" ;;
        esac
    fi

    l="$(to_lower "$R_USAGE")"
    getflag network.hosting network.is_hosting network.datacenter network.is_datacenter privacy.hosting privacy.is_hosting privacy.datacenter
    R_HOSTING="$FLAG"
    case "$l" in *hosting*|*datacenter*|*data\ center*|*idc*|*机房*|*数据中心*) R_HOSTING="yes" ;; esac
    getflag network.mobile network.is_mobile privacy.mobile;                R_MOBILE="$FLAG"
    case "$l" in *mobile*|*cellular*|*移动*) R_MOBILE="yes" ;; esac
    getflag privacy.proxy privacy.is_proxy network.proxy network.is_proxy network.proxy_flag; R_PROXY="$FLAG"
    getflag privacy.vpn privacy.is_vpn network.vpn network.is_vpn;          R_VPN="$FLAG"
    getflag privacy.tor privacy.is_tor network.tor network.is_tor;          R_TOR="$FLAG"
    getflag privacy.relay privacy.is_relay network.relay network.is_relay;  R_RELAY="$FLAG"
    case "$l" in *vpn*) R_VPN="yes" ;; *proxy*) R_PROXY="yes" ;; esac

    extract_sources
    if [ "$SRC_N" -eq 0 ]; then
        # 开放 API 未返回逐库明细：把聚合结果当作 1 个来源展示
        local ok=fail
        if [ -n "$R_CC$R_ASN$R_USAGE" ]; then ok=ok; fi
        active_flags
        SRC_SYN=1; SRC_N=1; reset_lists
        SN="${SN}1=IPCat$NL"; SCC="${SCC}1=$R_CC$NL"; SREGION="${SREGION}1=$R_REGION$NL"; SCITY="${SCITY}1=$R_CITY$NL"
        SASN="${SASN}1=$R_ASN$NL"; STYPE="${STYPE}1=$R_USAGE$NL"; SOK="${SOK}1=$ok$NL"; SFLAGS="${SFLAGS}1=$AFLAGS$NL"
    fi
}

# 开放 API 失败原因 → 中文提示
api_error_text() {
    local msg=""
    if [ -n "$API_BODY" ]; then
        load_json "$API_BODY"
        jg error && msg="$JV"
        [ -z "$msg" ] && jg code && msg="$JV"
        [ -z "$msg" ] && jg message && msg="$JV"
    fi
    case "$API_CODE" in
        400) API_ERR="IP 参数不合法或 action 无效（${msg:-bad_request}）" ;;
        405) API_ERR="请求方法不被允许（仅支持 GET）" ;;
        429) API_ERR="触发限流：免费 ip 接口为 2 次/分钟/IP${API_RETRY:+，请 ${API_RETRY}s 后重试}；可用 --key 使用付费额度" ;;
        502) API_ERR="上游检测失败，稍后重试（${msg:-detect_failed}）" ;;
        000) API_ERR="无法连接 $BASE（网络不通或超时）" ;;
        *)   API_ERR="接口返回 HTTP $API_CODE${msg:+（$msg）}" ;;
    esac
}

# 结果缓存：429 / 断网时回退
cache_file() { local d="${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/ipcat"; printf '%s/last-%s.json' "$d" "${TARGET_IP:-self}${FAMILY}" | tr ':' '_'; }
cache_save() {
    local f; f=$(cache_file)
    mkdir -p "${f%/*}" 2>/dev/null || return 0
    { date +%s; printf '%s\n' "$API_BODY"; } > "$f" 2>/dev/null
}
cache_load() { # 成功则设置 API_BODY 与 API_FROM_CACHE
    local f ts now age; f=$(cache_file)
    [ -r "$f" ] || return 1
    ts=$(head -1 "$f" 2>/dev/null); now=$(date +%s)
    case "$ts" in ''|*[!0-9]*) return 1 ;; esac
    age=$((now - ts)); [ "$age" -gt 86400 ] && return 1
    API_BODY=$(sed 1d "$f"); [ -n "$API_BODY" ] || return 1
    API_FROM_CACHE="$age"
    return 0
}

# ================================================================ 本机信息
S_OS=""; S_KERNEL=""; S_ARCH=""; S_VIRT=""; S_CPU=""; S_CORES=""; S_MEM=""; S_DISK=""
S_LOAD=""; S_UPTIME=""; S_NIC=""; S_IPLOCAL=""; S_GW=""; S_DNS=""; S_MTU=""
S_V4=""; S_V6=""; S_PROXYENV=""; S_API_MS=""; S_CONN_MS=""; S_HTTPVER=""; S_SKEW=""; S_PING_IP=""; S_TCPCC=""
LAT=""

sys_collect() {
    if [ -r /etc/os-release ]; then
        S_OS=$(. /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-${NAME:-Linux}}")
    else
        S_OS=$(uname -s 2>/dev/null)
    fi
    S_KERNEL=$(uname -r 2>/dev/null); S_ARCH=$(uname -m 2>/dev/null)

    S_VIRT=""
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        S_VIRT=$(systemd-detect-virt 2>/dev/null | head -1)
        [ "$S_VIRT" = "none" ] && S_VIRT="物理机"
    fi
    if [ -z "$S_VIRT" ]; then
        if [ -r /proc/1/cgroup ] && grep -qaE 'docker|kubepods|lxc' /proc/1/cgroup 2>/dev/null; then
            S_VIRT="容器"
        elif [ -r /sys/class/dmi/id/product_name ]; then
            S_VIRT=$(cat /sys/class/dmi/id/product_name 2>/dev/null)
        fi
    fi

    if [ -r /proc/cpuinfo ]; then
        if grep -qiE '^model name' /proc/cpuinfo; then
            S_CPU=$(grep -m1 -i '^model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//')
        elif grep -qiE '^Hardware' /proc/cpuinfo; then
            S_CPU=$(grep -m1 -i '^Hardware' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//')
        elif grep -qiE '^cpu model' /proc/cpuinfo; then
            S_CPU=$(grep -m1 -i '^cpu model' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//')
        fi
        S_CORES=$(grep -ciE '^processor' /proc/cpuinfo 2>/dev/null)
    fi
    [ -z "$S_CORES" ] || [ "$S_CORES" = 0 ] && S_CORES=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo "-")
    S_CPU=$(printf '%s' "$S_CPU" | sed 's/(R)//g; s/(TM)//g; s/CPU //g; s/  */ /g')

    if [ -r /proc/meminfo ]; then
        local mt ma st sf
        mt=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null)
        ma=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo 2>/dev/null)
        [ -z "$ma" ] && ma=$(awk '/^MemFree:/{print $2}' /proc/meminfo 2>/dev/null)
        [ -n "$mt" ] && S_MEM="$((${ma:-0} / 1024)) MiB 可用 / $((mt / 1024)) MiB"
        st=$(awk '/^SwapTotal:/{print $2}' /proc/meminfo 2>/dev/null)
        sf=$(awk '/^SwapFree:/{print $2}' /proc/meminfo 2>/dev/null)
        [ -n "$st" ] && [ "$st" -gt 0 ] 2>/dev/null && S_MEM="$S_MEM + Swap $(((st - ${sf:-0}) / 1024))/$((st / 1024)) MiB"
    fi

    local du dt
    du=$(df -Pk / 2>/dev/null | awk 'NR==2{print $3}')
    dt=$(df -Pk / 2>/dev/null | awk 'NR==2{print $2}')
    [ -n "$du" ] && [ -n "$dt" ] && [ "$dt" -gt 0 ] && S_DISK="$((du / 1024)) MiB / $((dt / 1024)) MiB ($((du * 100 / dt))%)"

    [ -r /proc/loadavg ] && S_LOAD=$(awk '{print $1", "$2", "$3}' /proc/loadavg 2>/dev/null)
    if [ -r /proc/uptime ]; then
        local up
        up=$(awk '{print int($1)}' /proc/uptime 2>/dev/null)
        S_UPTIME="$((up / 86400)) 天 $(((up % 86400) / 3600)) 小时"
    fi

    if command -v ip >/dev/null 2>&1; then
        S_NIC=$(ip route show default 2>/dev/null | awk '/default/{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
        S_GW=$(ip route show default 2>/dev/null | awk '/default/{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')
        [ -n "$S_NIC" ] && S_IPLOCAL=$(ip -4 addr show dev "$S_NIC" 2>/dev/null | awk '/inet /{print $2; exit}')
    elif command -v route >/dev/null 2>&1; then
        S_NIC=$(route -n 2>/dev/null | awk '$1=="0.0.0.0"{print $8; exit}')
        S_GW=$(route -n 2>/dev/null | awk '$1=="0.0.0.0"{print $2; exit}')
    fi
    if [ -z "$S_NIC" ] && [ -r /proc/net/route ]; then
        S_NIC=$(awk '$2=="00000000"{print $1; exit}' /proc/net/route 2>/dev/null)
    fi
    [ -n "$S_NIC" ] && [ -r "/sys/class/net/$S_NIC/mtu" ] && S_MTU=$(cat "/sys/class/net/$S_NIC/mtu" 2>/dev/null)

    [ -r /etc/resolv.conf ] && S_DNS=$(awk '/^nameserver/{print $2}' /etc/resolv.conf 2>/dev/null | head -3 | tr '\n' ' ' | sed 's/ $//')

    # 代理变量只列名称，不回显值（避免泄露账号密码）
    local v names="" val
    for v in http_proxy https_proxy all_proxy ftp_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY; do
        eval "val=\${$v:-}"
        [ -n "$val" ] && names="$names $v"
    done
    S_PROXYENV="${names# }"
}

net_probe() { # 与 BASE 的连通性：v4 / v6 / 延迟 / 时钟偏差 / 开放 API 版本
    [ "$HAS_CURL" = 1 ] || return 0
    local u="$BASE/openapi.php?action=ping" t out body line srv now
    ( curl -4 -s -o /dev/null -w '%{http_code}' --max-time 5 "$u" > "$TMPD/v4" 2>/dev/null ) &
    ( curl -6 -s -o /dev/null -w '%{http_code}' --max-time 5 "$u" > "$TMPD/v6" 2>/dev/null ) &
    out=$(cu -s --max-time 8 -w "${NL}%{time_connect} %{time_total} %{http_version}" "$u" 2>/dev/null)
    wait
    S_V4=$(cat "$TMPD/v4" 2>/dev/null); S_V6=$(cat "$TMPD/v6" 2>/dev/null)
    line=$(printf '%s' "$out" | tail -n1); body=$(printf '%s' "$out" | sed '$d')
    if [ -n "$line" ]; then
        S_CONN_MS=$(printf '%s' "$line" | awk '{printf "%d", $1 * 1000}')
        S_API_MS=$(printf '%s' "$line" | awk '{printf "%d", $2 * 1000}')
        S_HTTPVER=$(printf '%s' "$line" | awk '{print $3}')
    fi
    case "$body" in
        "{"*)
            load_json "$body"
            jf client_ip client.ip; S_PING_IP="$JV"
            [ -z "$R_API_VER" ] && { jf version; R_API_VER="$JV"; }
            if [ "$DEEP" = 1 ] && jf time; then
                srv=$(date -d "$JV" +%s 2>/dev/null) && { now=$(date +%s); S_SKEW=$((now - srv)); }
            fi
            ;;
    esac
}

net_latency() { # --deep：多点 TCP 连接延迟
    [ "$HAS_CURL" = 1 ] || return 0
    local spec name host i=0 h
    h="${BASE#*://}"; h="${h%%/*}"
    for spec in "Cloudflare:1.1.1.1" "Google:8.8.8.8" "阿里DNS:223.5.5.5" "GitHub:github.com" "IPCat:$h"; do
        i=$((i + 1)); name="${spec%%:*}"; host="${spec#*:}"
        ( t=$(cu -s -o /dev/null -w '%{time_connect}' --max-time 4 "https://$host/" 2>/dev/null)
          ms=$(printf '%s' "$t" | awk '{printf "%d", $1 * 1000}')
          [ "${ms:-0}" -gt 0 ] 2>/dev/null && echo "$name=$ms" > "$TMPD/lat.$i" || echo "$name=超时" > "$TMPD/lat.$i" ) &
    done
    wait
    LAT=""
    i=1; while [ "$i" -le 5 ]; do LAT="$LAT$(cat "$TMPD/lat.$i" 2>/dev/null)$NL"; i=$((i + 1)); done
}

# ================================================================ 解锁检测
resolve_ip() {
    if [ "$HAS_GETENT" = 1 ]; then getent ahostsv4 "$1" 2>/dev/null | awk 'NR==1{print $1}'
    elif [ "$HAS_DIG" = 1 ]; then dig +short +time=2 +tries=1 A "$1" 2>/dev/null | head -1
    elif [ "$HAS_HOST" = 1 ]; then host -t A "$1" 2>/dev/null | awk '/has address/{print $4; exit}'
    fi
}
is_private_ip() {
    case "$1" in
        10.*|127.*|192.168.*|169.254.*|100.6[4-9].*|100.[7-9][0-9].*|100.1[0-2][0-9].*) return 0 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 0 ;;
        *) return 1 ;;
    esac
}
probe_mode() { # 域名被解析到内网地址 => DNS 解锁
    local ip; ip=$(resolve_ip "$1")
    if [ -n "$ip" ] && is_private_ip "$ip"; then echo "DNS"; else echo "直连"; fi
}

p_netflix() {
    local c1 c2 url cc
    c1=$(http_code 'https://www.netflix.com/title/81280792' "$SVC_TIMEOUT" -A "$UA")
    c2=$(http_code 'https://www.netflix.com/title/70143836' "$SVC_TIMEOUT" -A "$UA")
    url=$(cu -sL -o /dev/null -w '%{url_effective}' --max-time "$SVC_TIMEOUT" -A "$UA" 'https://www.netflix.com/title/80018499' 2>/dev/null)
    cc=$(printf '%s' "$url" | cut -d/ -f4 | cut -d- -f1)
    case "$cc" in title|"") cc="US" ;; *) cc=$(to_upper "$cc") ;; esac
    if [ "$c1" = 000 ] && [ "$c2" = 000 ]; then printf '失败\t-\t无响应'; return; fi
    if [ "$c1" = 200 ] || [ "$c2" = 200 ]; then printf '解锁\t%s\t完整库可播放' "$cc"; return; fi
    if [ "$c1" = 404 ] && [ "$c2" = 404 ]; then printf '部分\t%s\t仅自制剧' "$cc"; return; fi
    if [ "$c1" = 403 ] || [ "$c2" = 403 ]; then printf '屏蔽\t-\tIP 被封锁'; return; fi
    printf '受限\t-\tHTTP %s/%s' "$c1" "$c2"
}
p_disney() {
    local a body
    a=$(cu -s --max-time "$SVC_TIMEOUT" -X POST 'https://disney.api.edge.bamgrid.com/devices' \
        -H 'authorization: Bearer ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84' \
        -H 'content-type: application/json; charset=UTF-8' -A "$UA" \
        -d '{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}' 2>/dev/null)
    if [ -z "$a" ]; then printf '失败\t-\t接口无响应'; return; fi
    if ! printf '%s' "$a" | grep -q '"assertion"'; then printf '受限\t-\t设备注册被拒'; return; fi
    body=$(cu -sL --compressed -o /dev/null -w '%{url_effective}' --max-time "$SVC_TIMEOUT" -A "$UA" 'https://www.disneyplus.com/' 2>/dev/null)
    case "$body" in
        *unavailable*) printf '屏蔽\t-\t地区不可用' ;;
        *disneyplus.com*) printf '可达\t~\t设备注册通过' ;;
        *) printf '受限\t-\t跳转异常' ;;
    esac
}
p_youtube() {
    local body region
    body=$(cu -sL --compressed --max-time "$SVC_TIMEOUT" -A "$UA" -H 'Accept-Language: en' \
        -b 'CONSENT=YES+cb.20220301-11-p0.en+FX+700; PREF=tz=Asia.Shanghai' 'https://www.youtube.com/premium' 2>/dev/null)
    if [ -z "$body" ]; then printf '失败\t-\t无响应'; return; fi
    if printf '%s' "$body" | grep -q 'www.google.cn'; then printf '屏蔽\tCN\t跳转中国站'; return; fi
    if printf '%s' "$body" | grep -q 'Premium is not available in your country'; then printf '屏蔽\t-\t会员不可用'; return; fi
    region=$(printf '%s' "$body" | grep -oE '"contentRegion":"[A-Z]{2}"' | head -1 | cut -d'"' -f4)
    if [ -n "$region" ]; then printf '解锁\t%s\tPremium 可订阅' "$region"; return; fi
    printf '可达\t~\t页面正常'
}
p_prime() {
    local body region
    body=$(cu -sL --compressed --max-time "$SVC_TIMEOUT" -A "$UA" 'https://www.primevideo.com/' 2>/dev/null)
    if [ -z "$body" ]; then printf '失败\t-\t无响应'; return; fi
    region=$(printf '%s' "$body" | grep -oE '"currentTerritory":[[:space:]]*"[A-Z]{2}"' | head -1 | grep -oE '[A-Z]{2}' | head -1)
    if [ -n "$region" ]; then printf '解锁\t%s\t地区已识别' "$region"; return; fi
    printf '受限\t-\t无地区标识'
}
p_tiktok() {
    local body region
    body=$(cu -sL --compressed --max-time "$SVC_TIMEOUT" -A "$UA" -H 'Accept-Language: en' 'https://www.tiktok.com/' 2>/dev/null)
    if [ -z "$body" ]; then printf '失败\t-\t无响应'; return; fi
    if printf '%s' "$body" | grep -q 'Please wait'; then printf '受限\t-\t触发风控'; return; fi
    region=$(printf '%s' "$body" | grep -oE '"region":"[A-Z]{2}"' | head -1 | cut -d'"' -f4)
    if [ -n "$region" ]; then printf '解锁\t%s\t地区已识别' "$region"; return; fi
    printf '受限\t-\t无地区标识'
}
p_reddit() {
    local code body region
    body=$(cu -sL --compressed --max-time "$SVC_TIMEOUT" -A "$UA" -H 'Accept-Language: en-US,en;q=0.9' \
        -w "${NL}%{http_code}" 'https://www.reddit.com/svc/shreddit/reddit-chat' 2>/dev/null)
    code=$(printf '%s' "$body" | tail -1 | tr -d '\r')
    region=$(printf '%s' "$body" | grep -oE 'country="[A-Z]{2}"' | head -1 | cut -d'"' -f2)
    case "$code" in
        200) if [ -n "$region" ]; then printf '解锁\t%s\t接口放行' "$region"; else printf '可达\t~\t接口放行'; fi ;;
        403|451) printf '屏蔽\t-\t地区/风控拦截' ;;
        000|"") printf '失败\t-\t无响应' ;;
        *) printf '受限\t-\tHTTP %s' "$code" ;;
    esac
}
p_chatgpt() {
    local body loc
    body=$(cu -s --max-time "$SVC_TIMEOUT" -A "$UA" 'https://api.openai.com/compliance/cookie_requirements' 2>/dev/null)
    if printf '%s' "$body" | grep -q 'unsupported_country'; then printf '屏蔽\t-\t地区不支持'; return; fi
    loc=$(cu -s --max-time "$SVC_TIMEOUT" 'https://chatgpt.com/cdn-cgi/trace' 2>/dev/null | awk -F= '/^loc=/{print $2; exit}')
    if [ -n "$body" ] && [ -n "$loc" ]; then printf '解锁\t%s\t接口放行' "$loc"; return; fi
    printf '受限\t-\t接口异常'
}
p_claude() {
    local code loc
    code=$(http_code 'https://claude.ai/login' "$SVC_TIMEOUT" -A "$UA")
    loc=$(cu -s --max-time "$SVC_TIMEOUT" 'https://claude.ai/cdn-cgi/trace' 2>/dev/null | awk -F= '/^loc=/{print $2; exit}')
    case "$code" in
        200) printf '解锁\t%s\t登录页放行' "${loc:--}" ;;
        403) printf '受限\t%s\tCloudflare 风控' "${loc:--}" ;;
        451) printf '屏蔽\t%s\t地区限制' "${loc:--}" ;;
        000) printf '失败\t-\t无响应' ;;
        *) printf '受限\t%s\tHTTP %s' "${loc:--}" "$code" ;;
    esac
}
p_page() { # url [是否识别 403 为风控]
    local code
    code=$(http_code "$1" "$SVC_TIMEOUT" -A "$UA")
    case "$code" in
        200) printf '可达\t~\t页面可访问' ;;
        403) printf '受限\t-\tCloudflare 风控' ;;
        451) printf '屏蔽\t-\t地区限制' ;;
        000) printf '失败\t-\t无响应' ;;
        *) printf '受限\t-\tHTTP %s' "$code" ;;
    esac
}
p_gemini()     { p_page 'https://gemini.google.com/app'; }
p_copilot()    { p_page 'https://copilot.microsoft.com/'; }
p_perplexity() { p_page 'https://www.perplexity.ai/'; }

SVC_NAMES="Netflix Disney+ YouTube Prime TikTok Reddit ChatGPT Claude Gemini Copilot Perplexity"
SVC_DOMAINS="netflix.com disneyplus.com youtube.com primevideo.com tiktok.com reddit.com chatgpt.com claude.ai gemini.google.com copilot.microsoft.com perplexity.ai"
SVC_FUNCS="p_netflix p_disney p_youtube p_prime p_tiktok p_reddit p_chatgpt p_claude p_gemini p_copilot p_perplexity"
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"

svc_skip() { # 状态 备注
    local i=1
    SVC_STATUS="$NL"; SVC_REGION="$NL"; SVC_NOTE="$NL"; SVC_MODE="$NL"
    while [ "$i" -le 11 ]; do
        SVC_STATUS="$SVC_STATUS$i=$1$NL"; SVC_REGION="$SVC_REGION$i=-$NL"
        SVC_NOTE="$SVC_NOTE$i=$2$NL"; SVC_MODE="$SVC_MODE$i=-$NL"
        i=$((i + 1))
    done
}

svc_run_parallel() {
    local i=1 f out st rg nt md dom
    SVC_STATUS="$NL"; SVC_REGION="$NL"; SVC_NOTE="$NL"; SVC_MODE="$NL"
    for f in $SVC_FUNCS; do
        ( "$f" > "$TMPD/svc.$i" 2>/dev/null ) &
        i=$((i + 1))
    done
    wait
    i=1
    for f in $SVC_FUNCS; do
        dom=$(printf '%s' "$SVC_DOMAINS" | cut -d' ' -f"$i")
        out=$(cat "$TMPD/svc.$i" 2>/dev/null)
        st=$(printf '%s' "$out" | cut -f1); [ -z "$st" ] && st="失败"
        rg=$(printf '%s' "$out" | cut -f2)
        nt=$(printf '%s' "$out" | cut -f3)
        md=$(probe_mode "$dom")
        if [ "$rg" = "~" ]; then
            if [ -n "$R_CC" ]; then rg="$R_CC"; md="推断"; else rg="-"; fi
        fi
        SVC_STATUS="$SVC_STATUS$i=$st$NL"; SVC_REGION="$SVC_REGION$i=$rg$NL"
        SVC_NOTE="$SVC_NOTE$i=$nt$NL"; SVC_MODE="$SVC_MODE$i=$md$NL"
        i=$((i + 1))
    done
}

# ================================================================ 邮局 / DNSBL
M_LOCAL=""; M_OUT=""; M_OUT_TARGET=""; M_587=""; M_465=""; M_REMOTE=""
M_DNSBL=""; M_DNSBL_HIT=0; M_DNSBL_ALL=0; M_DNSBL_REF=0; M_DNSBL_NAMES=""

tcp_banner() { # host port timeout
    local host="$1" port="$2" t="${3:-5}" out=""
    if [ "$HAS_TIMEOUT" = 1 ]; then
        out=$(timeout "$((t + 1))" bash -c 'exec 3<>"/dev/tcp/$0/$1" || exit 1; IFS= read -r -t "$2" l <&3; printf "%s" "$l"' "$host" "$port" "$t" 2>/dev/null)
    elif [ "$HAS_NC" = 1 ]; then
        out=$( (sleep 2) | nc -w "$t" "$host" "$port" 2>/dev/null | head -1 )
    else
        printf 'UNKNOWN'; return
    fi
    printf '%s' "${out%$'\r'}"
}
tcp_open() { # host port timeout → 0 通 / 1 不通 / 2 无法检测
    local host="$1" port="$2" t="${3:-4}"
    if [ "$HAS_TIMEOUT" = 1 ]; then
        timeout "$((t + 1))" bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$host" "$port" 2>/dev/null
    elif [ "$HAS_NC" = 1 ]; then
        nc -z -w "$t" "$host" "$port" >/dev/null 2>&1
    else
        return 2
    fi
}

dns_a() { # 只认 A 记录；dig → host → getent
    if [ "$HAS_DIG" = 1 ]; then dig +short +time=2 +tries=1 A "$1" 2>/dev/null | head -1
    elif [ "$HAS_HOST" = 1 ]; then host -t A "$1" 2>/dev/null | awk '/has address/{print $4; exit}'
    elif [ "$HAS_GETENT" = 1 ]; then getent ahostsv4 "$1" 2>/dev/null | awk 'NR==1{print $1}'
    fi
}
mx_of() {
    local mx=""
    if [ "$HAS_DIG" = 1 ]; then
        mx=$(dig +short +time=2 +tries=1 MX "$1" 2>/dev/null | sort -n | head -1 | awk '{print $2}' | sed 's/\.$//')
    elif [ "$HAS_HOST" = 1 ]; then
        mx=$(host -t MX "$1" 2>/dev/null | awk '/mail is handled/{print $NF; exit}' | sed 's/\.$//')
    fi
    printf '%s' "$mx"
}
rdns_local() { # IPv4 反查
    local ip="$1"
    if [ "$HAS_DIG" = 1 ]; then dig +short +time=2 +tries=1 -x "$ip" 2>/dev/null | head -1 | sed 's/\.$//'
    elif [ "$HAS_HOST" = 1 ]; then host "$ip" 2>/dev/null | awk '/pointer/{print $NF; exit}' | sed 's/\.$//'
    elif [ "$HAS_GETENT" = 1 ]; then getent hosts "$ip" 2>/dev/null | awk '{print $2; exit}'
    fi
}

mail_collect() {
    M_LOCAL="未知"
    if command -v ss >/dev/null 2>&1; then
        M_LOCAL="空闲"
        ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE '(:25|\.25)$' && M_LOCAL="占用"
    elif command -v netstat >/dev/null 2>&1; then
        M_LOCAL="空闲"
        netstat -ltn 2>/dev/null | awk '{print $4}' | grep -qE '(:25|\.25)$' && M_LOCAL="占用"
    fi

    local specs svc dom fallback i=0 banner
    M_OUT_TARGET="smtp.mailgun.org"
    ( banner=$(tcp_banner "$M_OUT_TARGET" 25 4)
      case "$banner" in 220*) echo "可用" ;; UNKNOWN) echo "未知" ;; *) echo "阻断" ;; esac > "$TMPD/o25" ) &
    if [ "$DEEP" = 1 ]; then
        ( tcp_open smtp.gmail.com 587 4; case $? in 0) echo "可用" ;; 2) echo "未知" ;; *) echo "阻断" ;; esac > "$TMPD/o587" ) &
        ( tcp_open smtp.gmail.com 465 4; case $? in 0) echo "可用" ;; 2) echo "未知" ;; *) echo "阻断" ;; esac > "$TMPD/o465" ) &
    fi

    specs="Gmail:gmail.com:gmail-smtp-in.l.google.com
Outlook:outlook.com:outlook-com.olc.protection.outlook.com
QQ:qq.com:mx1.qq.com
163:163.com:163mx01.mxmail.netease.com
Yahoo:yahoo.com:mta5.am0.yahoodns.net
MailRU:mail.ru:mxs.mail.ru"
    while IFS=: read -r svc dom fallback; do
        [ -z "$svc" ] && continue
        i=$((i + 1))
        ( mx=$(mx_of "$dom"); [ -z "$mx" ] && mx="$fallback"
          res=$(tcp_banner "$mx" 25 4)
          case "$res" in 220*) echo "$svc:ok" ;; UNKNOWN) echo "$svc:na" ;; *) echo "$svc:no" ;; esac > "$TMPD/mx.$i" ) &
    done <<EOF
$specs
EOF
    wait
    M_OUT=$(cat "$TMPD/o25" 2>/dev/null); [ -z "$M_OUT" ] && M_OUT="未知"
    M_587=$(cat "$TMPD/o587" 2>/dev/null); M_465=$(cat "$TMPD/o465" 2>/dev/null)
    M_REMOTE=""
    local n=$i; i=1
    while [ "$i" -le "$n" ]; do
        M_REMOTE="$M_REMOTE$(cat "$TMPD/mx.$i" 2>/dev/null)$NL"
        i=$((i + 1))
    done
}

dnsbl_collect() { # IPv4 并行查询；127.255.255.* 为“拒绝公共解析器”，不算命中
    local ip="$1" rev z list a n=0 hit=0 ref=0 names="" i
    M_DNSBL_HIT=0; M_DNSBL_ALL=0; M_DNSBL_REF=0; M_DNSBL_NAMES=""
    [ -z "$ip" ] && { M_DNSBL="跳过"; return; }
    case "$ip" in *:*) M_DNSBL="跳过（仅支持 IPv4）"; return ;; esac
    if [ "$HAS_DIG" = 0 ] && [ "$HAS_HOST" = 0 ] && [ "$HAS_GETENT" = 0 ]; then
        M_DNSBL="跳过（需要 dig / host / getent）"; return
    fi
    rev=$(printf '%s' "$ip" | awk -F. '{print $4"."$3"."$2"."$1}')
    list="zen.spamhaus.org bl.spamcop.net b.barracudacentral.org psbl.surriel.com dnsbl-1.uceprotect.net dnsbl.dronebl.org all.s5h.net"
    [ "$DEEP" = 1 ] && list="$list ix.dnsbl.manitu.net dnsbl-2.uceprotect.net dyna.spamrats.com noptr.spamrats.com spam.spamrats.com"
    i=0
    for z in $list; do
        i=$((i + 1))
        ( a=$(dns_a "$rev.$z"); echo "$z $a" > "$TMPD/bl.$i" ) &
    done
    wait
    i=0
    for z in $list; do
        i=$((i + 1))
        a=$(awk '{print $2}' "$TMPD/bl.$i" 2>/dev/null)
        case "$a" in
            127.255.255.*) ref=$((ref + 1)) ;;
            127.*) n=$((n + 1)); hit=$((hit + 1)); names="$names $z" ;;
            *) n=$((n + 1)) ;;
        esac
    done
    M_DNSBL_ALL="$n"; M_DNSBL_HIT="$hit"; M_DNSBL_REF="$ref"; M_DNSBL_NAMES="${names# }"
    if [ "$n" -eq 0 ]; then M_DNSBL="未生效（公共 DNS 被拒绝，请改用本地递归解析）"
    elif [ "$hit" -gt 0 ]; then M_DNSBL="命中 $hit/$n：$M_DNSBL_NAMES"
    else M_DNSBL="正常 0/$n"; fi
}

# ================================================================ 取数
IP_REAL=""; IP_SHOW=""; REPORT_NOTE=""; LOOKUP=0

mask_ip() {
    case "$IP_REAL" in
        *:*) IP_SHOW=$(printf '%s' "$IP_REAL" | awk -F: '{printf "%s:%s:%s:*:*:*:*:*", $1,$2,$3}') ;;
        *.*.*.*) IP_SHOW=$(printf '%s' "$IP_REAL" | awk -F. '{printf "%s.%s.*.*", $1,$2}') ;;
        *) IP_SHOW="$IP_REAL" ;;
    esac
    [ "$FULL_IP" = 1 ] && IP_SHOW="$IP_REAL"
}

local_score() { # 接口未给出纯净度时的本地估算
    [ -n "$R_INDEX" ] && return 0
    case "$R_ASN$R_USAGE$R_CC" in "") return 0 ;; esac
    local s=100 h="${M_DNSBL_HIT:-0}"
    [ "$R_HOSTING" = yes ] && s=$((s - 25))
    [ "$R_PROXY" = yes ] && s=$((s - 25))
    [ "$R_VPN" = yes ] && s=$((s - 25))
    [ "$R_RELAY" = yes ] && s=$((s - 10))
    [ "$R_TOR" = yes ] && s=$((s - 40))
    [ "$h" -gt 0 ] && s=$((s - (h * 10 > 30 ? 30 : h * 10)))
    case "${R_ABUSE%%.*}" in ''|*[!0-9]*) ;; *) [ "${R_ABUSE%%.*}" -gt 25 ] && s=$((s - 15)) ;; esac
    [ "$s" -lt 0 ] && s=0
    R_INDEX="$s"; R_SCORE=$((100 - s)); LOCAL_SCORE=1
    if [ "$s" -ge 80 ]; then R_LEVELTEXT="低风险"; elif [ "$s" -ge 50 ]; then R_LEVELTEXT="中风险"; else R_LEVELTEXT="高风险"; fi
    [ -z "$R_VERDICT" ] && R_VERDICT="依据类型 / 标记 / DNSBL 估算"
}

# ================================================================ 在线可分享报告
want_share() {
    [ "$DEMO" = 1 ] && return 1
    if [ -n "$SHARE_REQ" ]; then [ "$SHARE_REQ" = 1 ]; return $?; fi
    [ "$AS_JSON" = 1 ] && return 1
    [ "$RAW" = 1 ] && return 1
    return 0
}

SH_AGREE_OK=""; SH_AGREE_TOTAL=""
compute_agreement() { # 多源归属一致性 → SH_AGREE_OK / SH_AGREE_TOTAL
    SH_AGREE_OK=""; SH_AGREE_TOTAL=""
    [ "$SRC_SYN" = 1 ] && return 0
    [ "$SRC_N" -le 0 ] && return 0
    local i=1 t=0 a=0
    while [ "$i" -le "$SRC_N" ]; do
        lr "$SOK" "$i"
        if [ "$LRV" = ok ]; then
            t=$((t + 1))
            lr "$SCC" "$i"
            [ -n "$R_CC" ] && [ "$LRV" = "$R_CC" ] && a=$((a + 1))
        fi
        i=$((i + 1))
    done
    SH_AGREE_TOTAL="$t"; SH_AGREE_OK="$a"
}

build_share_json() { # 输出体检摘要 JSON（仅白名单字段，不含网关 / DNS 等宿主机隐私）
    local i nm line st first mask=false cc region city asn typ okv flg svmode note
    [ "$FULL_IP" = 1 ] || mask=true
    compute_agreement
    printf '{"v":1,"version":"%s","generated_at":"%s","mode":"%s","deep":%s,"brief":%s,"api_state":"%s",' \
        "$(json_esc "$VERSION")" "$(json_esc "$NOW_ISO")" \
        "$([ "$LOOKUP" = 1 ] && echo lookup || echo self)" \
        "$([ "$DEEP" = 1 ] && echo true || echo false)" \
        "$([ "$BRIEF" = 1 ] && echo true || echo false)" \
        "$(json_esc "$API_STATE")"
    printf '"target":{"ip":"%s","masked":%s,"family":"%s"},' \
        "$(json_esc "$IP_SHOW")" "$mask" "$(json_esc "$R_FAMILY")"
    printf '"geo":{"country":"%s","country_code":"%s","region":"%s","city":"%s","postal":"%s","timezone":"%s","lat":"%s","lon":"%s","source":"%s"},' \
        "$(json_esc "$R_COUNTRY")" "$(json_esc "$R_CC")" "$(json_esc "$R_REGION")" "$(json_esc "$R_CITY")" \
        "$(json_esc "$R_POSTAL")" "$(json_esc "$R_TZ")" "$(json_esc "$R_LAT")" "$(json_esc "$R_LON")" "$(json_esc "$R_GEOSRC")"
    printf '"network":{"asn":"%s","org":"%s","isp":"%s","domain":"%s","usage":"%s","rdns":"%s","hosting":%s,"mobile":%s,"proxy":%s,"vpn":%s,"tor":%s,"relay":%s,"agree_ok":"%s","agree_total":"%s"},' \
        "$(json_esc "$R_ASN")" "$(json_esc "$R_ORG")" "$(json_esc "$R_ISP")" "$(json_esc "$R_DOMAIN")" \
        "$(json_esc "$R_USAGE")" "$(json_esc "$R_RDNS")" \
        "$([ "$R_HOSTING" = yes ] && echo true || echo false)" "$([ "$R_MOBILE" = yes ] && echo true || echo false)" \
        "$([ "$R_PROXY" = yes ] && echo true || echo false)" "$([ "$R_VPN" = yes ] && echo true || echo false)" \
        "$([ "$R_TOR" = yes ] && echo true || echo false)" "$([ "$R_RELAY" = yes ] && echo true || echo false)" \
        "$(json_esc "$SH_AGREE_OK")" "$(json_esc "$SH_AGREE_TOTAL")"
    printf '"score":{"index":"%s","risk":"%s","level":"%s","level_text":"%s","verdict":"%s","confidence":"%s","safety":"%s","dnsbl_hits":"%s","local_estimate":%s},' \
        "$(json_esc "$R_INDEX")" "$(json_esc "$R_SCORE")" "$(json_esc "$R_LEVEL")" "$(json_esc "$R_LEVELTEXT")" \
        "$(json_esc "$R_VERDICT")" "$(json_esc "$R_CONF")" "$(json_esc "$R_SAFETY")" \
        "$(json_esc "${R_DNSBL_HITS:-${M_DNSBL_HIT:-0}}")" "$([ "$LOCAL_SCORE" = 1 ] && echo true || echo false)"
    printf '"sources":['
    if [ "$SRC_SYN" = 0 ] && [ "$SRC_N" -gt 0 ]; then
        i=1
        while [ "$i" -le "$SRC_N" ]; do
            [ "$i" -gt 1 ] && printf ','
            lr "$SN" "$i"; nm="$LRV"; lr "$SCC" "$i"; cc="$LRV"
            lr "$SREGION" "$i"; region="$LRV"; lr "$SCITY" "$i"; city="$LRV"
            lr "$SASN" "$i"; asn="$LRV"; lr "$STYPE" "$i"; typ="$LRV"
            lr "$SOK" "$i"; okv="$LRV"; lr "$SFLAGS" "$i"; flg="$LRV"
            printf '{"name":"%s","cc":"%s","region":"%s","city":"%s","asn":"%s","type":"%s","ok":%s,"flags":"%s"}' \
                "$(json_esc "$nm")" "$(json_esc "$cc")" "$(json_esc "$region")" "$(json_esc "$city")" \
                "$(json_esc "$asn")" "$(json_esc "$typ")" "$([ "$okv" = ok ] && echo true || echo false)" "$(json_esc "$flg")"
            i=$((i + 1))
        done
    fi
    printf '],"services":['
    i=1
    while [ "$i" -le 11 ]; do
        [ "$i" -gt 1 ] && printf ','
        lr "$SVC_STATUS" "$i"; st="$LRV"; lr "$SVC_REGION" "$i"; region="$LRV"
        lr "$SVC_MODE" "$i"; svmode="$LRV"; lr "$SVC_NOTE" "$i"; note="$LRV"
        nm=$(printf '%s' "$SVC_NAMES" | cut -d' ' -f"$i")
        printf '{"name":"%s","status":"%s","region":"%s","mode":"%s","note":"%s"}' \
            "$(json_esc "$nm")" "$(json_esc "$st")" "$(json_esc "$region")" "$(json_esc "$svmode")" "$(json_esc "$note")"
        i=$((i + 1))
    done
    printf '],"mail":{"local25":"%s","out25":"%s","out587":"%s","out465":"%s","dnsbl":"%s","dnsbl_hits":"%s","dnsbl_total":"%s","dnsbl_names":"%s","remote":[' \
        "$(json_esc "$M_LOCAL")" "$(json_esc "$M_OUT")" "$(json_esc "$M_587")" "$(json_esc "$M_465")" \
        "$(json_esc "$M_DNSBL")" "${M_DNSBL_HIT:-0}" "${M_DNSBL_ALL:-0}" "$(json_esc "$M_DNSBL_NAMES")"
    first=1
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        nm="${line%%:*}"; st="${line#*:}"
        [ "$first" = 1 ] || printf ','; first=0
        printf '{"name":"%s","state":"%s"}' "$(json_esc "$nm")" "$(json_esc "$st")"
    done <<EOF
$M_REMOTE
EOF
    printf ']},"latency":['
    first=1
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        nm="${line%%=*}"; st="${line#*=}"
        [ "$first" = 1 ] || printf ','; first=0
        printf '{"name":"%s","value":"%s"}' "$(json_esc "$nm")" "$(json_esc "$st")"
    done <<EOF
$LAT
EOF
    printf '],"system":{"os":"%s","kernel":"%s","arch":"%s","virt":"%s","cpu":"%s","cores":"%s","mem":"%s","disk":"%s","load":"%s","uptime":"%s","ipv4":"%s","ipv6":"%s","api_ms":"%s","conn_ms":"%s","httpver":"%s","skew":"%s"},' \
        "$(json_esc "$S_OS")" "$(json_esc "$S_KERNEL")" "$(json_esc "$S_ARCH")" "$(json_esc "$S_VIRT")" \
        "$(json_esc "$S_CPU")" "$(json_esc "$S_CORES")" "$(json_esc "$S_MEM")" "$(json_esc "$S_DISK")" \
        "$(json_esc "$S_LOAD")" "$(json_esc "$S_UPTIME")" "$(json_esc "$S_V4")" "$(json_esc "$S_V6")" \
        "$(json_esc "$S_API_MS")" "$(json_esc "$S_CONN_MS")" "$(json_esc "$S_HTTPVER")" "$(json_esc "$S_SKEW")"
    printf '"warnings":"%s"}\n' "$(json_esc "$R_WARN")"
}

share_upload() { # 上传摘要生成 https://ipcat.bid/r/<id> 短链；失败静默降级不影响主流程
    SHARE_STATE="skip"; SHARE_URL=""; SHARE_ID=""; SHARE_ERR=""
    SHARE_MASKED=1; [ "$FULL_IP" = 1 ] && SHARE_MASKED=0
    [ -z "$IP_REAL" ] && return 0
    build_share_json > "$TMPD/share.json" 2>/dev/null || { SHARE_STATE="fail"; SHARE_ERR="payload"; return 0; }
    [ -s "$TMPD/share.json" ] || { SHARE_STATE="fail"; SHARE_ERR="payload"; return 0; }
    local resp="" code="000" out=""
    if [ "$HAS_CURL" = 1 ]; then
        out=$(cu -sS --max-time 12 -A "IPCat-CLI/$VERSION" -H 'Content-Type: application/json' -H 'Accept: application/json' \
            --data-binary "@$TMPD/share.json" -w "${NL}%{http_code}" "$BASE/api/cli-share" 2>/dev/null)
        code=$(printf '%s' "$out" | tail -n1 | tr -d '\r')
        resp=$(printf '%s' "$out" | sed '$d')
    else
        resp=$(wget -q -T 12 $FAMILY --header='Content-Type: application/json' --header='Accept: application/json' \
            --post-file="$TMPD/share.json" -O - "$BASE/api/cli-share" 2>/dev/null)
        case "$resp" in "{"*) code=200 ;; *) code=000 ;; esac
    fi
    SHARE_URL=$(printf '%s' "$resp" | sed -n 's/.*"url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
    SHARE_ID=$(printf '%s' "$resp" | sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
    if [ "$code" = "200" ] && [ -n "$SHARE_URL" ]; then
        SHARE_STATE="ok"
    else
        SHARE_STATE="fail"; SHARE_ERR="HTTP ${code:-000}"; SHARE_URL=""; SHARE_ID=""
    fi
    return 0
}

render_share() {
    case "$SHARE_STATE" in
        ok)
            printf '\n  %s在线报告%s  %s%s%s\n' "$B$FG_GREEN" "$R" "$U$FG_BLUE" "$SHARE_URL" "$R"
            if [ "$SHARE_MASKED" = 1 ]; then
                printf '  %s%s%s\n' "$FG_GRAY" "IP 已打码 · 链接 30 天有效 · 直接贴到群里 / 论坛求助即可（-f 公开完整 IP，--no-share 关闭）" "$R"
            else
                printf '  %s%s%s\n' "$FG_GRAY" "含完整 IP · 链接 30 天有效 · 直接贴到群里 / 论坛求助即可（--no-share 关闭）" "$R"
            fi
            ;;
        fail)
            if [ "$SHARE_REQ" = 1 ]; then
                printf '\n  %s在线报告生成失败（%s），已跳过，不影响本地报告。%s\n' "$FG_YELLOW" "${SHARE_ERR:-网络异常}" "$R"
            fi
            ;;
    esac
    return 0
}

collect() {
    if [ "$DEMO" = 1 ]; then demo_data; return; fi

    progress "查询 IPCat 开放 API" 8
    local url="$BASE/openapi.php?action=ip"
    [ -n "$TARGET_IP" ] && url="$url&ip=$TARGET_IP"
    api_call "$url"
    if [ "$API_CODE" = 000 ] && [ "$HAS_CURL" = 1 ]; then   # 网络抖动重试一次
        sleep 1; api_call "$url"
    fi

    case "$API_BODY" in "{"*) load_json "$API_BODY" ;; *) J="$NL" ;; esac
    jg ok; local okv="$JV"
    if [ "$API_CODE" = 200 ] && [ "$okv" != "false" ] && { jf geo.country geo.country_code geo.city network.asn network.isp client.ip; }; then
        API_STATE="ok"; cache_save
        parse_api
    else
        api_error_text
        API_STATE="fail"
        if cache_load; then
            load_json "$API_BODY"
            API_STATE="cache"; parse_api
            REPORT_NOTE="$API_ERR；已回退到 ${API_FROM_CACHE}s 前的缓存结果"
        else
            REPORT_NOTE="$API_ERR；仅显示本机探测"
            J="$NL"
        fi
    fi

    IP_REAL="$R_IP"
    [ -z "$IP_REAL" ] && IP_REAL="$TARGET_IP"
    [ -z "$IP_REAL" ] && IP_REAL="$(fetch "$BASE/openapi.php?action=ping" 8 | sed -n 's/.*"client_ip" *: *"\([^"]*\)".*/\1/p')"
    [ -z "$IP_REAL" ] && IP_REAL="$(fetch 'https://api64.ipify.org' 6)"
    [ -z "$R_IP" ] && R_IP="$IP_REAL"
    [ -n "$TARGET_IP" ] && LOOKUP=1
    [ "$R_MODE" = lookup ] && [ -n "$TARGET_IP" ] && LOOKUP=1
    R_SRC_LABEL="本机出口"; [ "$LOOKUP" = 1 ] && R_SRC_LABEL="指定 IP"
    mask_ip

    progress "采集本机信息" 35
    sys_collect
    net_probe
    [ "$DEEP" = 1 ] && net_latency

    if [ "$LOOKUP" = 1 ]; then
        svc_skip "跳过" "指定 IP"
        M_LOCAL="跳过"; M_OUT="跳过"; M_REMOTE=""
        progress "DNSBL 黑名单" 80
        dnsbl_collect "$IP_REAL"
    elif [ "$FAST" = 1 ]; then
        svc_skip "跳过" "--fast"
        M_LOCAL="跳过"; M_OUT="跳过"; M_REMOTE=""; M_DNSBL="跳过"
    elif [ "$HAS_CURL" = 0 ]; then
        svc_skip "跳过" "需要 curl"
        progress "邮局与黑名单" 70
        mail_collect; dnsbl_collect "$IP_REAL"
    else
        progress "解锁检测（11 个目标并行）" 55
        svc_run_parallel
        progress "邮局与黑名单" 80
        mail_collect
        dnsbl_collect "$IP_REAL"
    fi

    if [ -z "$R_RDNS" ] && [ -n "$IP_REAL" ]; then
        case "$IP_REAL" in *:*) ;; *) R_RDNS="$(rdns_local "$IP_REAL")" ;; esac
    fi
    active_flags
    local_score
    progress "生成报告" 95
}

# ---------------------------------------------------------------- 进度
SPIN=0
progress() { # text percent
    [ "$QUIET" = 1 ] && return 0
    [ -t 2 ] || return 0
    local chars='|/-\' c
    SPIN=$((SPIN + 1))
    c=$(printf '%s' "$chars" | cut -c $((SPIN % 4 + 1)))
    printf '\r\033[2K  %s%s%s %s %s%3d%%%s' "$FG_CYAN" "$c" "$R" "$1" "$B" "${2:-0}" "$R" >&2
}
progress_done() { [ "$QUIET" = 1 ] && return 0; [ -t 2 ] || return 0; printf '\r\033[2K' >&2; }

# ================================================================ 渲染
SEC=0
sec_title() {
    SEC=$((SEC + 1))
    local cn
    case "$SEC" in
        1) cn="一" ;; 2) cn="二" ;; 3) cn="三" ;; 4) cn="四" ;;
        5) cn="五" ;; 6) cn="六" ;; 7) cn="七" ;; *) cn="$SEC" ;;
    esac
    printf '\n%s%s、%s%s\n' "$B$FG_CYAN" "$cn" "$1" "$R"
    printf '%s%s%s\n' "$D" "$(repeat '-' 72)" "$R"
}
kv() { # label value [width]
    local label="$1" value="$2" w="${3:-12}" n
    calc_w "$label"; n=$((w - CALC_W)); [ "$n" -lt 0 ] && n=0
    printf '  %s%s%*s%s %s\n' "$FG_GRAY" "$label" "$n" '' "$R" "$value"
}
SCOL=""
status_color() {
    case "$1" in
        解锁|正常|可用|放行) SCOL="$BG_GREEN" ;;
        可达) SCOL="$BG_CYAN" ;;
        受限|部分|占用|未知) SCOL="$BG_YELLOW" ;;
        屏蔽|失败|命中|阻断) SCOL="$BG_RED" ;;
        *) SCOL="" ;;
    esac
}
flag_cn() { case "$1" in proxy) printf '代理' ;; vpn) printf 'VPN' ;; tor) printf 'Tor' ;; relay) printf '中继' ;; hosting) printf '机房' ;; *) printf '%s' "$1" ;; esac; }

render_head() {
    hline '#' 72
    center_c "$B" "IPCat · 服务器网络体检报告" 72; printf '\n'
    center_c "$D" "https://ipcat.bid  ·  Server Network Report" 72; printf '\n'
    hline '#' 72
    kv "检测目标" "$IP_SHOW  ${D}(${R_SRC_LABEL:-本机出口}${R_FAMILY:+ · $R_FAMILY})${R}" 10
    kv "报告时间" "$NOW" 10
    kv "脚本版本" "v$VERSION  ${D}·${R} 开放 API ${FG_GREEN}${R_API_VER:-?}${R} ${D}· 数据源 ${SRC_N}${R}$([ "$SRC_SYN" = 1 ] && printf ' %s(聚合)%s' "$D" "$R")" 10
    case "$API_STATE" in
        cache) kv "提示" "${FG_YELLOW}${REPORT_NOTE}${R}" 10 ;;
        fail)  kv "提示" "${FG_RED}${REPORT_NOTE}${R}" 10 ;;
    esac
    [ -n "$R_WARN" ] && kv "接口提示" "${FG_YELLOW}${R_WARN}${R}" 10
    [ -n "$S_PROXYENV" ] && [ "$LOOKUP" = 0 ] && kv "注意" "${FG_YELLOW}检测到代理变量，探测流量可能经由代理出口${R}" 10
    return 0
}

render_summary() {
    local i st ok_m=0 ok_a=0 pct col lvl
    for i in 1 2 3 4 5 6; do lr "$SVC_STATUS" "$i"; case "$LRV" in 解锁|可达) ok_m=$((ok_m + 1)) ;; esac; done
    for i in 7 8 9 10 11; do lr "$SVC_STATUS" "$i"; case "$LRV" in 解锁|可达) ok_a=$((ok_a + 1)) ;; esac; done
    pct=${R_INDEX:-0}; case "$pct" in ''|*[!0-9]*) pct=0 ;; esac
    if [ -z "$R_INDEX" ]; then col=""; lvl="-"
    elif [ "$pct" -ge 80 ]; then col="$BG_GREEN"; lvl="${R_LEVELTEXT:-低风险}"
    elif [ "$pct" -ge 50 ]; then col="$BG_YELLOW"; lvl="${R_LEVELTEXT:-中风险}"
    else col="$BG_RED"; lvl="${R_LEVELTEXT:-高风险}"; fi
    printf '\n  %s总评%s ' "$B" "$R"
    cellp "$col" "$lvl" 8
    printf ' %s纯净度 %s%s  ' "$D" "${R_INDEX:--}" "$R"
    if [ "$R_HOSTING" = yes ]; then cellp "$BG_RED" "机房" 6; elif [ "$R_MOBILE" = yes ]; then cellp "$BG_GREEN" "移动" 6; elif [ -z "$R_ASN$R_USAGE$R_CC" ]; then cellp "" "未知" 6; else cellp "" "住宅/普通" 9; fi
    printf '\n'
    if [ "$FAST" = 0 ] && [ "$LOOKUP" = 0 ]; then
        printf '       %s流媒体%s %s/6  %sAI%s %s/5  %s出站25%s %s' "$FG_GRAY" "$R" "$ok_m" "$FG_GRAY" "$R" "$ok_a" "$FG_GRAY" "$R" "${M_OUT:--}"
        if [ "${M_DNSBL_ALL:-0}" -gt 0 ]; then printf '  %sDNSBL%s %s/%s' "$FG_GRAY" "$R" "$M_DNSBL_HIT" "$M_DNSBL_ALL"; fi
        printf '\n'
    elif [ "${M_DNSBL_ALL:-0}" -gt 0 ]; then
        printf '       %sDNSBL%s %s/%s 命中\n' "$FG_GRAY" "$R" "$M_DNSBL_HIT" "$M_DNSBL_ALL"
    fi
}

render_basic() {
    sec_title "基础信息（IPCat 开放 API）"
    local asn_disp loc_disp cc_disp ok_n agree pct ntype
    [ -n "$R_ASN" ] && asn_disp="${FG_GREEN}${B}${R_ASN}${R}" || asn_disp="${FG_YELLOW}未分配${R}"
    kv "自治系统号" "$asn_disp" 11
    kv "组织" "${R_ORG:--}" 11
    kv "ISP" "${R_ISP:-${R_ORG:--}}" 11
    [ -n "$R_DOMAIN" ] && kv "域名" "$R_DOMAIN" 11

    loc_disp=""
    [ -n "$R_REGION" ] && [ "$R_REGION" != "$R_CITY" ] && loc_disp="$R_REGION"
    [ -n "$R_CITY" ] && loc_disp="${loc_disp:+$loc_disp }$R_CITY"
    [ -n "$R_POSTAL" ] && loc_disp="${loc_disp:+$loc_disp }$R_POSTAL"
    kv "城市" "${loc_disp:--}" 11
    [ -n "$R_LAT" ] && [ -n "$R_LON" ] && kv "坐标" "$R_LAT, $R_LON" 11

    if [ -n "$R_CC" ]; then
        cc_disp="${FG_GREEN}[$R_CC]${R} ${R_COUNTRY}"
        [ -n "$R_TZ" ] && cc_disp="$cc_disp  ${D}· $R_TZ${R}"
    else
        cc_disp="-"
    fi
    kv "使用地" "$cc_disp" 11

    if [ "$SRC_SYN" = 0 ] && [ -n "$R_CC" ]; then
        cnt "$SOK" "ok"; ok_n=$CNT; [ "$ok_n" -le 0 ] && ok_n=1
        cnt "$SCC" "$R_CC"; agree=$CNT
        pct=$((agree * 100 / ok_n))
        if [ "$pct" -ge 80 ]; then cc_disp="$FG_GREEN"; elif [ "$pct" -ge 50 ]; then cc_disp="$FG_YELLOW"; else cc_disp="$FG_RED"; fi
        kv "归属一致性" "${cc_disp}${agree}/${ok_n} 源一致${R}  ${D}(${pct}%)${R}" 11
    fi

    ntype="${FG_GREEN}普通网络${R}"
    [ "$R_HOSTING" = yes ] && ntype="${BG_RED}${B}${FG_WHITE} 机房 ${R}"
    [ "$R_MOBILE" = yes ] && ntype="${BG_GREEN}${B}${FG_WHITE} 移动 ${R}"
    [ "$R_PROXY" = yes ] && ntype="$ntype ${BG_YELLOW}${B}${FG_WHITE} 代理 ${R}"
    [ "$R_VPN" = yes ] && ntype="$ntype ${BG_YELLOW}${B}${FG_WHITE} VPN ${R}"
    [ "$R_TOR" = yes ] && ntype="$ntype ${BG_RED}${B}${FG_WHITE} Tor ${R}"
    [ "$R_RELAY" = yes ] && ntype="$ntype ${BG_YELLOW}${B}${FG_WHITE} 中继 ${R}"
    [ -n "$R_USAGE" ] && ntype="$ntype ${D}(${R_USAGE})${R}"
    kv "网络类型" "$ntype" 11
    kv "反向解析" "${R_RDNS:--}" 11
    [ -n "$R_GEOSRC" ] && kv "主数据源" "$R_GEOSRC" 11
}

src_short() {
    case "$1" in
        IP2Location) SRC_SHORT="IP2Loc" ;;
        IPinfo.io|IPinfo) SRC_SHORT="IPinfo" ;;
        Bilibili) SRC_SHORT="Bili" ;;
        ipwho.is) SRC_SHORT="ipwho" ;;
        *[!\ -~]*) SRC_SHORT="源" ;;
        *) SRC_SHORT="${1:0:8}" ;;
    esac
}
SRC_SHORT=""

pick_sources() {
    local idx=1 n=0
    OKIDX=""; OK_TOTAL=0
    while [ "$idx" -le "$SRC_N" ]; do
        lr "$SOK" "$idx"
        if [ "$LRV" = ok ]; then
            OK_TOTAL=$((OK_TOTAL + 1))
            if [ "$n" -lt 7 ]; then OKIDX="$OKIDX $idx"; n=$((n + 1)); fi
        fi
        idx=$((idx + 1))
    done
}
row_label() { printf '  %s' "$FG_GRAY"; pad_r "$1" 7; printf '%s' "$R"; }
src_header() {
    local idx
    row_label "$1"
    for idx in $OKIDX; do lr "$SN" "$idx"; src_short "$LRV"; cellp "" "$SRC_SHORT" 9; done
    printf '\n'
}
src_footer() { # 未展开 / 无响应 的来源说明
    local idx fails="" fname
    [ "$SRC_SYN" = 1 ] && return 0
    if [ "$OK_TOTAL" -lt "$SRC_N" ]; then
        idx=1
        while [ "$idx" -le "$SRC_N" ]; do
            lr "$SOK" "$idx"
            if [ "$LRV" != ok ]; then lr "$SN" "$idx"; fname="$LRV"; fails="${fails:+$fails }${fname%% *}"; fi
            idx=$((idx + 1))
        done
        printf '  %s' "$D"
        [ "$OK_TOTAL" -gt 7 ] && printf '另有 %s 个未展开 · ' "$((OK_TOTAL - 7))"
        printf '%s 个无响应' "$((SRC_N - OK_TOTAL))"
        [ -n "$fails" ] && printf '：%s' "$fails"
        printf '%s\n' "$R"
    elif [ "$OK_TOTAL" -gt 7 ]; then
        printf '  %s另有 %s 个数据源未展开（--json 查看全部）%s\n' "$D" "$((OK_TOTAL - 7))" "$R"
    fi
}
type_cell() {
    local t="$1" l
    l="$(to_lower "$t")"
    case "$l" in
        "") cellp "" "-" 9 ;;
        *hosting*|*datacenter*|*data\ center*|*idc*|*机房*|*数据中心*) cellp "$BG_RED" "机房" 9 ;;
        *mobile*|*cellular*|*移动*|*手机*) cellp "$BG_GREEN" "移动" 9 ;;
        *vpn*|*proxy*|*代理*|*relay*) cellp "$BG_YELLOW" "代理" 9 ;;
        *cdn*) cellp "$BG_YELLOW" "CDN" 9 ;;
        *business*|*commercial*|*商业*|*企业*) cellp "" "商业" 9 ;;
        *education*|*university*|*教育*) cellp "" "教育" 9 ;;
        *government*|*military*) cellp "" "政务" 9 ;;
        *residential*|*isp*|*home*|*家宽*|*住宅*|*普通*) cellp "" "住宅" 9 ;;
        *海外*|*国外*) cellp "" "海外" 9 ;;
        *) case "$t" in *[!\ -~]*) t="其他" ;; esac; cellp "" "${t:0:8}" 9 ;;
    esac
}

render_type() {
    sec_title "IP 类型属性"
    pick_sources
    if [ "$OK_TOTAL" -eq 0 ]; then kv "数据源" "${FG_YELLOW}本次无可用数据源${R}" 8; return; fi
    local idx a
    src_header "数据库"
    row_label "类型"; for idx in $OKIDX; do lr "$STYPE" "$idx"; type_cell "$LRV"; done; printf '\n'
    row_label "ASN";      for idx in $OKIDX; do lr "$SASN" "$idx"; a="${LRV%% *}"; cellp "" "${a:--}" 9; done; printf '\n'
    row_label "地区";     for idx in $OKIDX; do lr "$SCC" "$idx"; cellp "" "[${LRV:--}]" 9; done; printf '\n'
    src_footer
}

render_score() {
    sec_title "风险评分"
    local pct v hits total col lvl line idx
    pct=${R_INDEX:-}; case "$pct" in ''|*[!0-9]*) pct="" ;; esac
    if [ -n "$pct" ]; then
        if [ "$pct" -ge 80 ]; then col="$FG_GREEN"; elif [ "$pct" -ge 50 ]; then col="$FG_YELLOW"; else col="$FG_RED"; fi
        lvl="${R_LEVELTEXT:-$R_LEVEL}"
        printf '  %s' "$FG_GRAY"; pad_r "IPCat 纯净度" 12; printf '%s [' "$R"
        barp "$pct" 100 26 "$col"
        printf '] %s%3s%s/100  %s%s%s' "$B" "$pct" "$R" "$col" "${lvl:--}" "$R"
        [ "$LOCAL_SCORE" = 1 ] && printf ' %s(本地估算)%s' "$D" "$R"
        printf '\n'

        v=${R_SCORE:-$((100 - pct))}; case "$v" in ''|*[!0-9]*) v=$((100 - pct)) ;; esac
        if [ "$v" -ge 60 ]; then col="$FG_RED"; elif [ "$v" -ge 25 ]; then col="$FG_YELLOW"; else col="$FG_GREEN"; fi
        printf '  %s' "$FG_GRAY"; pad_r "风险分" 12; printf '%s [' "$R"
        barp "$v" 100 26 "$col"
        printf '] %s%3s%s/100  %s\n' "$B" "$v" "$R" "${R_VERDICT:--}"
    else
        kv "纯净度" "${D}接口未返回评分${R}" 12
    fi

    # 风险标记：真多源时按来源统计；聚合时直接列出标记
    if [ "$SRC_SYN" = 0 ]; then
        hits=0; total=0; idx=1
        while [ "$idx" -le "$SRC_N" ]; do
            lr "$SOK" "$idx"
            if [ "$LRV" = ok ]; then
                total=$((total + 1))
                lr "$SFLAGS" "$idx"; line="$LRV"
                [ -n "${line// /}" ] && hits=$((hits + 1))
            fi
            idx=$((idx + 1))
        done
        [ "$total" -eq 0 ] && total=1
        if [ "$hits" -gt 0 ]; then col="$FG_RED"; else col="$FG_GREEN"; fi
        printf '  %s' "$FG_GRAY"; pad_r "多源命中" 12; printf '%s [' "$R"
        barp "$hits" "$total" 26 "$col"
        printf '] %s%s/%s 源%s  ' "$B" "$hits" "$total" "$R"
        if [ "$hits" -gt 0 ]; then printf '%s代理 / VPN / Tor / 机房%s\n' "$FG_RED" "$R"; else printf '%s未发现风险标记%s\n' "$FG_GREEN" "$R"; fi
    else
        local fl="" f
        for f in $AFLAGS; do fl="${fl:+$fl · }$(flag_cn "$f")"; done
        if [ -n "$fl" ]; then kv "风险标记" "${FG_RED}${fl}${R}" 12; else kv "风险标记" "${FG_GREEN}未发现代理 / VPN / Tor / 机房标记${R}" 12; fi
    fi

    if [ "${M_DNSBL_ALL:-0}" -gt 0 ] 2>/dev/null; then
        if [ "$M_DNSBL_HIT" -gt 0 ]; then col="$FG_RED"; else col="$FG_GREEN"; fi
        printf '  %s' "$FG_GRAY"; pad_r "DNSBL" 12; printf '%s [' "$R"
        barp "$M_DNSBL_HIT" "$M_DNSBL_ALL" 26 "$col"
        printf '] %s%s/%s 命中%s  ' "$B" "$M_DNSBL_HIT" "$M_DNSBL_ALL" "$R"
        if [ "$M_DNSBL_HIT" -gt 0 ]; then printf '%s需申诉%s\n' "$FG_RED" "$R"; else printf '%s干净%s\n' "$FG_GREEN" "$R"; fi
    else
        kv "DNSBL" "${D}${M_DNSBL:-未检测}${R}" 12
    fi

    [ -n "$R_CONF" ] && kv "风险置信度" "$R_CONF ${D}(0-1，信号越少越低)${R}" 12
    [ -n "$R_ABUSE" ] && kv "AbuseIPDB" "$R_ABUSE" 12
    [ -n "$R_FACTORS" ] && kv "风险因子" "$R_FACTORS" 12
    [ -n "$R_USECASES" ] && kv "适用场景" "$R_USECASES" 12
    return 0
}

render_factor() {
    sec_title "风险因子"
    pick_sources
    if [ "$OK_TOTAL" -eq 0 ]; then kv "数据源" "${FG_YELLOW}本次无可用数据源${R}" 8; return; fi
    local row title field idx flags
    src_header "库"
    row_label "地区"; for idx in $OKIDX; do lr "$SCC" "$idx"; cellp "" "[${LRV:--}]" 9; done; printf '\n'
    for row in "代理:proxy" "VPN:vpn" "Tor:tor" "中继:relay" "机房:hosting"; do
        title="${row%%:*}"; field="${row##*:}"
        # 中继行只有当任一来源给出时才显示
        if [ "$field" = relay ]; then case "$SFLAGS" in *relay*) ;; *) continue ;; esac; fi
        row_label "$title"
        for idx in $OKIDX; do
            lr "$SFLAGS" "$idx"; flags="$LRV"
            case " $flags " in *" $field "*) cellp "$BG_RED" "是" 9 ;; *) cellp "" "否" 9 ;; esac
        done
        printf '\n'
    done
    src_footer
}

svc_block() { # start end cellwidth
    local s="$1" e="$2" w="$3" i name st rg
    row_label "服务商"
    i=$s; while [ "$i" -le "$e" ]; do name=$(printf '%s' "$SVC_NAMES" | cut -d' ' -f"$i"); cellp "" "$name" "$w"; i=$((i + 1)); done; printf '\n'
    row_label "状态"
    i=$s; while [ "$i" -le "$e" ]; do lr "$SVC_STATUS" "$i"; st="$LRV"; status_color "$st"; cellp "$SCOL" "$st" "$w"; i=$((i + 1)); done; printf '\n'
    row_label "地区"
    i=$s; while [ "$i" -le "$e" ]; do
        lr "$SVC_REGION" "$i"; rg="$LRV"
        case "$rg" in ""|"~"|"-") cellp "" "-" "$w" ;; *) cellp "" "[$rg]" "$w" ;; esac
        i=$((i + 1))
    done; printf '\n'
    row_label "方式"
    i=$s; while [ "$i" -le "$e" ]; do lr "$SVC_MODE" "$i"; cellp "" "${LRV:--}" "$w"; i=$((i + 1)); done; printf '\n'
}

render_media() {
    sec_title "流媒体及 AI 服务解锁检测"
    if [ "$LOOKUP" = 1 ]; then kv "状态" "${D}指定 IP 查询：解锁检测只对本机出口有意义，已跳过${R}" 7; return; fi
    if [ "$FAST" = 1 ]; then kv "状态" "${D}已用 --fast 跳过${R}" 7; return; fi
    svc_block 1 6 9
    printf '\n'
    svc_block 7 11 12
    printf '\n  %s解锁=地区已识别且放行；可达=页面正常但无地区标识；部分=仅自制剧；受限=风控；屏蔽=地区不可用。%s\n' "$D" "$R"
    printf '  %s方式：直连=普通解析；DNS=域名解析到内网地址（疑似 DNS 解锁）；推断=地区取自出口归属。%s\n' "$D" "$R"
}

render_mail() {
    sec_title "邮局连通性及黑名单"
    local col line dnsbl_disp
    if [ "$M_LOCAL" != "跳过" ]; then
        case "$M_LOCAL" in 空闲) col="$BG_GREEN" ;; 占用|未知) col="$BG_YELLOW" ;; *) col="" ;; esac
        printf '  %s' "$FG_GRAY"; pad_r "本地 25 端口" 14; printf '%s ' "$R"; cellp "$col" "$M_LOCAL" 8; printf '\n'
        case "$M_OUT" in 可用) col="$BG_GREEN" ;; 阻断) col="$BG_RED" ;; 未知) col="$BG_YELLOW" ;; *) col="" ;; esac
        printf '  %s' "$FG_GRAY"; pad_r "出站 25 测试" 14; printf '%s ' "$R"; cellp "$col" "$M_OUT" 8
        printf ' %s%s%s\n' "$D" "$M_OUT_TARGET" "$R"
        if [ -n "$M_587" ]; then
            case "$M_587" in 可用) col="$BG_GREEN" ;; 阻断) col="$BG_RED" ;; *) col="$BG_YELLOW" ;; esac
            printf '  %s' "$FG_GRAY"; pad_r "出站 587 测试" 14; printf '%s ' "$R"; cellp "$col" "$M_587" 8; printf ' %ssmtp.gmail.com%s\n' "$D" "$R"
            case "$M_465" in 可用) col="$BG_GREEN" ;; 阻断) col="$BG_RED" ;; *) col="$BG_YELLOW" ;; esac
            printf '  %s' "$FG_GRAY"; pad_r "出站 465 测试" 14; printf '%s ' "$R"; cellp "$col" "$M_465" 8; printf ' %ssmtp.gmail.com%s\n' "$D" "$R"
        fi
        printf '  %s' "$FG_GRAY"; pad_r "远端 25 连通" 14; printf '%s' "$R"
        if [ -z "$M_REMOTE" ]; then
            printf '%s\n' "${D}跳过${R}"
        else
            local rn=0 rok=0 rokl="" rsvc rstate
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                rsvc="${line%%:*}"; rstate="${line##*:}"
                rn=$((rn + 1))
                if [ "$rstate" = ok ]; then rok=$((rok + 1)); rokl="${rokl:+$rokl }$rsvc"; fi
            done <<EOF
$M_REMOTE
EOF
            if [ "$rok" -eq 0 ]; then
                cellp "$BG_RED" "全部阻断" 8; printf ' %s%s 个目标均超时%s\n' "$D" "$rn" "$R"
            elif [ "$rok" -eq "$rn" ]; then
                cellp "$BG_GREEN" "全部可达" 8; printf ' %s%s/%s 可达 · %s%s\n' "$D" "$rok" "$rn" "$rokl" "$R"
            else
                cellp "$BG_YELLOW" "部分可达" 8; printf ' %s%s/%s 可达 · %s%s\n' "$D" "$rok" "$rn" "$rokl" "$R"
            fi
        fi
    elif [ "$LOOKUP" = 1 ]; then
        kv "端口测试" "${D}指定 IP 查询，已跳过${R}" 14
    else
        kv "端口测试" "${D}已用 --fast 跳过${R}" 14
    fi

    if [ -n "$M_DNSBL" ]; then
        dnsbl_disp="$M_DNSBL"
        case "$M_DNSBL" in
            命中*)
                local zc
                zc=$(printf '%s' "$M_DNSBL_NAMES" | wc -w | tr -d ' ')
                if [ "$zc" -gt 3 ]; then
                    dnsbl_disp="命中 $M_DNSBL_HIT/$M_DNSBL_ALL：$(printf '%s' "$M_DNSBL_NAMES" | awk '{print $1", "$2", "$3}') 等 $zc 个"
                fi
                ;;
        esac
        [ "${M_DNSBL_REF:-0}" -gt 0 ] && dnsbl_disp="$dnsbl_disp ${D}(${M_DNSBL_REF} 个列表拒绝了公共解析器，已忽略)${R}"
        kv "DNSBL" "$dnsbl_disp" 14
    fi
}

render_system() {
    sec_title "本机与网络环境"
    local v4 v6 line name val lat=""
    kv "发行版" "${S_OS:--}" 12
    kv "内核 / 架构" "${S_KERNEL:--} / ${S_ARCH:--}" 12
    [ -n "$S_VIRT" ] && kv "虚拟化" "$S_VIRT" 12
    [ -n "$S_CPU" ] && kv "CPU" "$S_CPU ${D}× ${S_CORES}${R}" 12
    [ -n "$S_MEM" ] && kv "内存 / 磁盘" "$S_MEM  ${D}·${R}  ${S_DISK:--}" 12
    kv "负载 / 运行" "${S_LOAD:--}  ${D}·${R}  ${S_UPTIME:--}" 12
    kv "网卡 / 地址" "${S_NIC:--} ${D}·${R} ${S_IPLOCAL:--} ${D}· MTU ${S_MTU:--}${R}" 12
    kv "网关 / DNS" "${S_GW:--}  ${D}·${R}  ${S_DNS:--}" 12

    case "$S_V4" in 200|204) v4="${FG_GREEN}可用${R}" ;; ""|000) v4="${FG_YELLOW}不可用${R}" ;; *) v4="${FG_RED}异常${R}" ;; esac
    case "$S_V6" in 200|204) v6="${FG_GREEN}可用${R}" ;; ""|000) v6="${FG_YELLOW}不可用${R}" ;; *) v6="${FG_RED}异常${R}" ;; esac
    kv "协议栈" "IPv4 $v4  ${D}·${R}  IPv6 $v6" 12

    if [ -n "$S_PROXYENV" ]; then
        kv "代理变量" "${FG_YELLOW}${S_PROXYENV}${R} ${D}(仅名称，不回显值)${R}" 12
    else
        kv "代理变量" "${D}未设置${R}" 12
    fi
    [ -n "$S_API_MS" ] && kv "接口延迟" "${S_API_MS} ms ${D}· TCP ${S_CONN_MS} ms · HTTP/${S_HTTPVER}${R}" 12
    if [ -n "$S_SKEW" ]; then
        local ab=${S_SKEW#-}
        if [ "$ab" -ge 30 ]; then kv "时钟偏差" "${FG_YELLOW}${S_SKEW}s${R} ${D}（偏差过大会导致 TLS / 邮件签名异常，建议校时）${R}" 12
        else kv "时钟偏差" "${FG_GREEN}${S_SKEW}s${R}" 12; fi
    fi
    if [ -n "$LAT" ]; then
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            name="${line%%=*}"; val="${line#*=}"
            case "$val" in *[!0-9]*) lat="$lat ${FG_RED}$name 超时${R} ${D}|${R}" ;; *) lat="$lat $name ${B}${val}${R}ms ${D}|${R}" ;; esac
        done <<EOF
$LAT
EOF
        kv "多点延迟" "${lat% ${D}|${R}}" 12
    fi
    return 0
}

render_tail() {
    printf '\n%s%s%s\n' "$D" "$(repeat '-' 72)" "$R"
    render_share
    printf '  %s数据来源%s %s/openapi.php（开放 API）+ 本机探测\n' "$FG_GRAY" "$R" "$BASE"
    printf '  %s报告时间%s %s\n' "$FG_GRAY" "$R" "$NOW"
    printf '  %s仅代表本次出口 IP 的即时状态；地区判定受数据源精度影响，仅供参考。%s\n' "$D" "$R"
}

render_ad() {
    [ "$NO_AD" = 1 ] && return 0
    [ "$DEMO" = 1 ] && return 0
    local txt line
    txt=$(fetch "$BASE/adfeed.php?format=text&limit=2" 10)
    [ -z "$txt" ] && return 0
    printf '\n'
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        case "$line" in
            http*) printf '  %s%s%s\n' "$U$FG_BLUE" "$line" "$R" ;;
            广告*) printf '  %s%s%s\n' "$FG_YELLOW" "$line" "$R" ;;
            *) printf '  %s%s%s\n' "$D" "$line" "$R" ;;
        esac
    done <<EOF
$txt
EOF
}

# ================================================================ JSON 输出
json_out() {
    local i st rg md nt lat_first=1 line
    printf '{"ok":%s,"version":"%s","generated_at":"%s","target":"%s","mode":"%s","deep":%s,' \
        "$([ "$API_STATE" = fail ] && echo false || echo true)" "$VERSION" "$(json_esc "$NOW_ISO")" "$(json_esc "$IP_REAL")" \
        "$([ "$LOOKUP" = 1 ] && echo lookup || echo self)" "$([ "$DEEP" = 1 ] && echo true || echo false)"
    printf '"api":{"state":"%s","http":"%s","error":"%s","retry_after":"%s","raw":' \
        "$API_STATE" "$API_CODE" "$(json_esc "$API_ERR")" "$(json_esc "$API_RETRY")"
    case "$API_BODY" in "{"*"}") printf '%s' "$API_BODY" ;; *) printf 'null' ;; esac
    printf '},"summary":{"purity":"%s","risk_score":"%s","level":"%s","local_estimate":%s,"flags":"%s","asn":"%s","cc":"%s"},' \
        "$(json_esc "$R_INDEX")" "$(json_esc "$R_SCORE")" "$(json_esc "$R_LEVELTEXT")" "$([ "$LOCAL_SCORE" = 1 ] && echo true || echo false)" \
        "$(json_esc "$AFLAGS")" "$(json_esc "$R_ASN")" "$(json_esc "$R_CC")"
    printf '"system":{"os":"%s","kernel":"%s","arch":"%s","virt":"%s","cpu":"%s","cores":"%s","mem":"%s","disk":"%s","load":"%s","uptime":"%s","nic":"%s","local_ip":"%s","gateway":"%s","dns":"%s","ipv4":"%s","ipv6":"%s","api_ms":"%s","clock_skew":"%s","proxy_env":"%s"},' \
        "$(json_esc "$S_OS")" "$(json_esc "$S_KERNEL")" "$(json_esc "$S_ARCH")" "$(json_esc "$S_VIRT")" \
        "$(json_esc "$S_CPU")" "$(json_esc "$S_CORES")" "$(json_esc "$S_MEM")" "$(json_esc "$S_DISK")" \
        "$(json_esc "$S_LOAD")" "$(json_esc "$S_UPTIME")" "$(json_esc "$S_NIC")" "$(json_esc "$S_IPLOCAL")" \
        "$(json_esc "$S_GW")" "$(json_esc "$S_DNS")" "$(json_esc "$S_V4")" "$(json_esc "$S_V6")" \
        "$(json_esc "$S_API_MS")" "$(json_esc "$S_SKEW")" "$(json_esc "$S_PROXYENV")"
    printf '"services":['
    i=1
    while [ "$i" -le 11 ]; do
        [ "$i" -gt 1 ] && printf ','
        lr "$SVC_STATUS" "$i"; st="$LRV"; lr "$SVC_REGION" "$i"; rg="$LRV"
        lr "$SVC_MODE" "$i"; md="$LRV"; lr "$SVC_NOTE" "$i"; nt="$LRV"
        printf '{"name":"%s","status":"%s","region":"%s","mode":"%s","note":"%s"}' \
            "$(printf '%s' "$SVC_NAMES" | cut -d' ' -f"$i")" "$(json_esc "$st")" "$(json_esc "$rg")" "$(json_esc "$md")" "$(json_esc "$nt")"
        i=$((i + 1))
    done
    printf '],"mail":{"local25":"%s","outbound25":"%s","outbound587":"%s","outbound465":"%s","dnsbl":"%s","dnsbl_hits":%s,"dnsbl_total":%s},' \
        "$(json_esc "$M_LOCAL")" "$(json_esc "$M_OUT")" "$(json_esc "$M_587")" "$(json_esc "$M_465")" "$(json_esc "$M_DNSBL")" \
        "${M_DNSBL_HIT:-0}" "${M_DNSBL_ALL:-0}"
    printf '"latency":{'
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        [ "$lat_first" = 1 ] || printf ','
        lat_first=0
        printf '"%s":"%s"' "$(json_esc "${line%%=*}")" "$(json_esc "${line#*=}")"
    done <<EOF
$LAT
EOF
    printf '},"share":{"state":"%s","id":"%s","url":"%s","masked":%s}}\n' \
        "$(json_esc "$SHARE_STATE")" "$(json_esc "$SHARE_ID")" "$(json_esc "$SHARE_URL")" \
        "$([ "$FULL_IP" = 1 ] && echo false || echo true)"
}

# ================================================================ ping / info 子命令
mini_action() {
    api_call "$BASE/openapi.php?action=$1"
    if [ -z "$API_BODY" ]; then echo "请求失败（HTTP ${API_CODE:-000}）：$BASE" >&2; return 1; fi
    if [ "$AS_JSON" = 1 ] || [ "$RAW" = 1 ]; then printf '%s\n' "$API_BODY"; return 0; fi
    load_json "$API_BODY"
    printf '%s%s · action=%s · HTTP %s%s\n' "$B$FG_CYAN" "$BASE/openapi.php" "$1" "$API_CODE" "$R"
    printf '%s%s%s\n' "$D" "$(repeat '-' 72)" "$R"
    local k v
    while IFS=$'\t' read -r k v; do
        [ -z "$k" ] && continue
        printf '  %s' "$FG_GRAY"; pad_r "$k" 30; printf '%s %s\n' "$R" "$v"
    done <<EOF
${J#"$NL"}
EOF
}

# ================================================================ 演示数据
demo_data() {
    IP_REAL="203.0.113.42"; FULL_IP=1; API_STATE="demo"; API_CODE=200
    R_IP="$IP_REAL"; R_FAMILY="IPv4"; R_MODE="self"; R_SRC_LABEL="本机出口"; R_API_VER="2.0"
    R_CC="JP"; R_COUNTRY="Japan"; R_REGION="Tokyo"; R_CITY="Tokyo"; R_POSTAL="100-0001"
    R_TZ="+09:00"; R_LAT="35.68950"; R_LON="139.69171"; R_GEOSRC="IP2Location"
    R_ASN="AS2516"; R_ORG="KDDI CORPORATION"; R_ISP="KDDI"; R_USAGE="ISP"
    R_INDEX="92"; R_SCORE="8"; R_LEVELTEXT="低风险"
    R_VERDICT="未发现明显风险信号"; R_CONF="0.68"; R_RDNS="p1234-ipbfp501.tokyo.ocn.ne.jp"
    R_USECASES="建站 / 服务器部署 · 社交 / 电商账号 · 隐私 / 匿名访问"
    SRC_N=10; reset_lists
    local i=1 n c a t
    while [ "$i" -le 10 ]; do
        case "$i" in
            1)  n="IP2Location"; c="JP"; a="AS2516"; t="ISP" ;;
            2)  n="DB-IP";       c="JP"; a="";       t="" ;;
            3)  n="IPinfo.io";   c="JP"; a="AS2516"; t="isp" ;;
            4)  n="Bilibili";    c="JP"; a="";       t="海外" ;;
            5)  n="ip-api";      c="JP"; a="AS2516 KDDI CORPORATION"; t="isp" ;;
            6)  n="ipwho.is";    c="JP"; a="AS2516"; t="residential" ;;
            7)  n="ipapi.is";    c="JP"; a="AS2516"; t="isp" ;;
            8)  n="IPQuery";     c="JP"; a="AS2516"; t="isp" ;;
            9)  n="IP.SB";       c="JP"; a="AS2516"; t="isp" ;;
            10) n="IPure";       c="JP"; a="AS2516"; t="residential" ;;
        esac
        SN="$SN$i=$n$NL"; SCC="$SCC$i=$c$NL"; SASN="$SASN$i=$a$NL"; STYPE="$STYPE$i=$t$NL"
        SOK="$SOK$i=ok$NL"; SFLAGS="$SFLAGS$i=$NL"; SCITY="$SCITY$i=Tokyo$NL"; SREGION="$SREGION$i=Tokyo$NL"
        i=$((i + 1))
    done
    S_OS="Debian GNU/Linux 12 (bookworm)"; S_KERNEL="6.1.0-13-amd64"; S_ARCH="x86_64"
    S_VIRT="kvm"; S_CPU="Intel Xeon E5-2680 v4 @ 2.40GHz"; S_CORES="4"
    S_MEM="3620 MiB 可用 / 3936 MiB"; S_DISK="18432 MiB / 40960 MiB (45%)"
    S_LOAD="0.08, 0.12, 0.09"; S_UPTIME="12 天 7 小时"
    S_NIC="eth0"; S_IPLOCAL="10.0.0.5/24"; S_GW="10.0.0.1"; S_DNS="1.1.1.1 8.8.8.8"; S_MTU="1500"
    S_V4="200"; S_V6="200"; S_API_MS="142"; S_CONN_MS="38"; S_HTTPVER="2"; S_SKEW="0"
    LAT="Cloudflare=4${NL}Google=6${NL}阿里DNS=58${NL}GitHub=121${NL}IPCat=38$NL"

    local sts rgs mds st rg
    sts="解锁 解锁 解锁 解锁 解锁 屏蔽 解锁 解锁 可达 可达 受限"
    rgs="JP JP JP JP JP - JP JP JP JP -"
    mds="直连 直连 直连 直连 直连 直连 直连 直连 推断 推断 直连"
    SVC_STATUS="$NL"; SVC_REGION="$NL"; SVC_NOTE="$NL"; SVC_MODE="$NL"
    i=1; for st in $sts; do SVC_STATUS="$SVC_STATUS$i=$st$NL"; i=$((i + 1)); done
    i=1; for rg in $rgs; do SVC_REGION="$SVC_REGION$i=$rg$NL"; i=$((i + 1)); done
    i=1; for st in $mds; do SVC_MODE="$SVC_MODE$i=$st$NL"; SVC_NOTE="$SVC_NOTE$i=示例$NL"; i=$((i + 1)); done

    M_LOCAL="空闲"; M_OUT="可用"; M_OUT_TARGET="smtp.mailgun.org"; M_587="可用"; M_465="可用"
    M_REMOTE="Gmail:ok${NL}Outlook:ok${NL}QQ:no${NL}163:ok${NL}Yahoo:ok${NL}MailRU:no$NL"
    M_DNSBL="正常 0/7"; M_DNSBL_HIT=0; M_DNSBL_ALL=7
    mask_ip
    active_flags
}

# ================================================================ 主流程
NOW=""; NOW_ISO=""
main() {
    exec </dev/null      # 防止子进程吃掉 curl | bash 的脚本内容
    parse_args "$@"
    [ -n "${IPCAT_NO_SHARE:-}" ] && [ "${IPCAT_NO_SHARE}" != "0" ] && SHARE_REQ=0
    setup_color
    detect_tools
    init_tmp
    NOW=$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null | sed 's/[[:space:]]*$//')
    [ -z "$NOW" ] && NOW=$(date 2>/dev/null)
    NOW_ISO=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date)

    if [ -n "$MINI" ]; then mini_action "$MINI"; return $?; fi

    if [ "$RAW" = 1 ] && [ "$DEMO" = 0 ]; then
        local u="$BASE/openapi.php?action=ip"
        [ -n "$TARGET_IP" ] && u="$u&ip=$TARGET_IP"
        api_call "$u"
        printf '%s\n' "$API_BODY"
        case "$API_CODE" in 200) return 0 ;; *) return 1 ;; esac
    fi

    collect
    if want_share; then
        progress "生成在线报告" 97
        share_upload
    fi
    progress_done

    if [ "$AS_JSON" = 1 ]; then json_out; return 0; fi

    render_head
    render_summary
    render_basic
    [ "$BRIEF" = 1 ] || render_type
    render_score
    [ "$BRIEF" = 1 ] || render_factor
    render_media
    render_mail
    [ "$BRIEF" = 1 ] || render_system
    render_tail
    render_ad
    return 0
}

main "$@"; exit $?