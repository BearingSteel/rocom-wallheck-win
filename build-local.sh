#!/bin/sh
# 本地构建入口:用工作区自带的 Go 工具链(.tools/goroot)离线编译 RocoWallhack。
#
# 和 build.sh 的区别:系统 PATH 里没有 go 时也能直接跑。首次运行会把 go.mod 要求的
# Go 版本下载解压到 .tools/goroot,之后完全离线,不碰系统目录、不改 PATH。
#
# 用法:
#   ./build-local.sh            # 等价于 ./build.sh,输出 roco-overlay/RocoWallhack-*.exe
#   ./build-local.sh test       # 跑单元测试
#   ./build-local.sh vet        # 静态检查
#   ./build-local.sh clean      # 清掉构建缓存和产物(不删 Go 工具链)
#
# 环境变量:GO_VERSION 强制指定 Go 版本(默认取 roco-overlay/go.mod 的 go 行,
#          该版本下不到时退到同大版本的最新稳定版)。
set -eu
cd "$(dirname "$0")"
ROOT=$PWD

TOOLS="$ROOT/.tools"
GOROOT_DIR="$TOOLS/goroot"
GOCACHE_DIR="$TOOLS/gocache"
GOBIN="$GOROOT_DIR/bin/go"

LOG_LAST=
log() {
    [ "$1" = "$LOG_LAST" ] && return 0
    LOG_LAST=$1
    echo "[build-local] $*" >&2
}
die() { log "错误: $*"; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "缺少命令 $1"; }

# ---------------------------------------------------------------------------
# 1. 确定/准备 Go 工具链
# ---------------------------------------------------------------------------

# 取某个 go 二进制的版本号(输出形如 1.27.4);取不到返回空。
go_version_of() {
    "$1" version 2>/dev/null | sed -n 's/^go version go\([^ ]*\) .*/\1/p' | head -n 1
}

# 探测某个 go 二进制能否正常执行,且版本不低于 go.mod 要求(同大版本且次版本够高)。
# 注意别用 GOROOT/bin/go 去跑 `go env`:那个 go 默认会去找 $HOME/sdk 下同版本的
# 工具链,可能在用户级配置的 GOTOOLCHAIN 下失败,造成误判。直接看 version 输出最稳。
probe_go() {
    _bin=$1
    [ -x "$_bin" ] || return 1
    _v=$(go_version_of "$_bin")
    [ -n "$_v" ] || return 1
    if [ "$(printf '%s\n%s\n' "$NEED_VERSION" "$_v" | sort -t. -k1,1n -k2,2n -k3,3n | head -n 1)" = "$NEED_VERSION" ]; then
        return 0
    fi
    log "已安装的 go$_v 低于 go.mod 要求的 go$NEED_VERSION,需要重装"
    return 1
}

# 从 go.dev 的官方清单里取指定归档的 sha256;取不到时输出空串。
# JSON 会被压成一行,所以按 filename 做锚点再取同一对象里的 sha256。
fetch_sha256() {
    curl -fsSL --max-time 30 "https://go.dev/dl/?mode=json" 2>/dev/null \
        | tr -d ' \t\n' \
        | grep -o "\"filename\":\"$1\",\"os\":[^}]*" \
        | sed -n 's/.*"sha256":"\([0-9a-f]\{64\}\)".*/\1/p' \
        | head -n 1
}

# 列出清单里某个大版本下的所有稳定版,从新到旧(不依赖 sort -V)。
list_versions() {
    _want=$1
    curl -fsSL --max-time 30 "https://go.dev/dl/?mode=json" 2>/dev/null \
        | tr -d ' \t\n' \
        | grep -o '"version":"go[0-9.]*","stable":true' \
        | sed 's/"version":"go//; s/","stable":true//' \
        | awk -F. -v m="$_want" '$2 == m' \
        | sort -t. -k2,2nr -k3,3nr
}

# 按优先级尝试安装:candidates 里的版本逐个试,成功即返回 0。
install_go() {
    _os=$(uname -s | tr '[:upper:]' '[:lower:]')
    case "$_os" in
        linux | darwin) ;;
        *) die "不支持的平台 $_os,请手动安装 Go ≥ 1.$NEED_MAJOR 后重试" ;;
    esac
    _arch=$(uname -m)
    case "$_arch" in
        x86_64 | amd64) _arch=amd64 ;;
        aarch64 | arm64) _arch=arm64 ;;
        *) die "不支持的 CPU 架构 $_arch" ;;
    esac

    log "本地还没有可用的 Go,开始安装 ($_os-$_arch)"
    _tried=
    for _ver in "$@"; do
        [ -n "$_ver" ] || continue
        _ver=${_ver#go}
        _file="go$_ver.$_os-$_arch.tar.gz"
        log "尝试 go$_ver"
        if _try_install "$_file" "$_ver"; then
            return 0
        fi
        _tried="$_tried go$_ver"
        # 网络问题就不用再试别的版本了
        [ "$_net_ok" = 1 ] || break
    done
    die "Go 工具链安装失败(试过:${_tried:- 无})。可手动解压官方 tar.gz 到 $GOROOT_DIR 后重试"
}

# 下载并安装指定归档。$1=文件名 $2=期望版本号(不带 go 前缀)。成功返回 0。
_try_install() {
    _file=$1
    _wantver=$2
    _url="https://go.dev/dl/$_file"
    _tmp="$TOOLS/$_file.part"
    _net_ok=0
    log "下载 $_url ..."
    # -sS:安静但保留错误输出;-f:HTTP 错误码直接失败
    if ! curl -fSL -sS --retry 2 --connect-timeout 15 --max-time 600 -o "$_tmp" "$_url"; then
        rm -f "$_tmp"
        return 1
    fi
    # 下载成功:即使校验失败也是"网络通",可以继续试别的版本
    _net_ok=1
    # 没写 -z 的 curl 不会检查 HTTP 状态;防一手 200 返回的错误页
    if [ "$(head -c 2 "$_tmp")" != "$(printf '\037\213')" ]; then
        log "下载到的不是 gzip 压缩包(可能是错误页),丢弃"
        rm -f "$_tmp"
        return 1
    fi
    _want=$(fetch_sha256 "$_file") || true
    if [ -n "$_want" ]; then
        _got=$(sha256sum "$_tmp" | cut -d' ' -f1)
        if [ "$_got" != "$_want" ]; then
            log "sha256 不匹配,$_file 丢弃"
            rm -f "$_tmp"
            return 1
        fi
        log "sha256 校验通过"
    else
        log "提示: 拿不到官方 sha256,跳过校验(仍会验证能否解压和执行)"
    fi
    rm -rf "$GOROOT_DIR.tmp"
    mkdir -p "$GOROOT_DIR.tmp"
    if ! tar -xzf "$_tmp" -C "$GOROOT_DIR.tmp" --strip-components=1; then
        log "$_file 解压失败"
        rm -f "$_tmp"
        rm -rf "$GOROOT_DIR.tmp"
        return 1
    fi
    rm -f "$_tmp"
    rm -rf "$GOROOT_DIR"
    mv "$GOROOT_DIR.tmp" "$GOROOT_DIR"
    _got=$(go_version_of "$GOBIN")
    if [ "$_got" != "$_wantver" ]; then
        log "解压后版本是 '${_got:-无法执行}',不是 go$_wantver"
        rm -rf "$GOROOT_DIR"
        return 1
    fi
    log "go$_got 已就绪($GOROOT_DIR)"
    return 0
}

need tar

NEED_VERSION=$(sed -n 's/^go *\([0-9.][0-9.]*\).*/\1/p' roco-overlay/go.mod 2>/dev/null | head -n 1)
[ -n "$NEED_VERSION" ] || die "读不到 roco-overlay/go.mod 里的 go 版本"
NEED_MAJOR=$(printf '%s' "$NEED_VERSION" | cut -d. -f2)
SYSTEM_GO=$(command -v go 2>/dev/null || true)
GO=

# 系统 go 优先;它版本太旧时退到本地工具链;都没有就装一份。
if [ -n "$SYSTEM_GO" ] && probe_go "$SYSTEM_GO"; then
    GO=$SYSTEM_GO
    log "使用系统 Go: $("$GO" version)"
elif [ -x "$GOBIN" ] && probe_go "$GOBIN"; then
    GO=$GOBIN
    log "使用本地 Go: $("$GO" version)"
else
    need curl
    need sha256sum
    mkdir -p "$TOOLS"
    # 版本候选顺序:手动指定 > go.mod 要求的 > 只和 go.mod 同大版本的最新稳定版
    # (不同大版本的 Go 语言特性和 runtime 行为都可能不同,不拿它顶替)
    SAME_MAJOR_LATEST=$(list_versions "$NEED_MAJOR" 2>/dev/null | head -n 1) || true
    # shellcheck disable=SC2086
    install_go "${GO_VERSION:-}" "$NEED_VERSION" "$SAME_MAJOR_LATEST"
    GO=$GOBIN
fi

# ---------------------------------------------------------------------------
# 2. 构建环境:离线、vendor、缓存放工作区
# ---------------------------------------------------------------------------
export GOROOT=$("$GO" env GOROOT)
export PATH="$GOROOT/bin:$PATH"
export GOCACHE="$GOCACHE_DIR"
export GOFLAGS=-mod=vendor
# 完全不联网取依赖;依赖都在 vendor/ 里
export GOPROXY=off
# 交叉编译 Windows exe 不需要 CGO
export CGO_ENABLED=0
# 让 go 不要读写用户级 go env 配置(避免外部配置干扰)
export GOENV=off

mkdir -p "$GOCACHE_DIR" "$TOOLS/gopath"

case "${1:-build}" in
    build | "")
        # build 不接受额外参数,保持和 build.sh 一致
        log "开始构建(离线, vendor)..."
        ./build.sh
        ;;
    test)
        shift
        log "运行测试..."
        ( cd roco-overlay && "$GO" test "$@" ./... )
        ;;
    vet)
        # 构建目标是 Windows,所以同时按 windows 平台检查。
        # win_windows.go 里有 4 处 Win32 调用的 unsafe.Pointer 会被 vet 提示,
        # 属已知写法,不影响构建;需要干净输出时: ./build-local.sh vet -unsafeptr=false
        shift
        log "运行 vet (windows/amd64)..."
        ( cd roco-overlay && GOOS=windows GOARCH=amd64 "$GO" vet "$@" ./... )
        ;;
    clean)
        log "清理构建缓存..."
        "$GO" clean -cache 2>/dev/null || true
        rm -rf "$GOCACHE_DIR" "$TOOLS/gopath"
        rm -f roco-overlay/RocoWallhack*.exe
        log "完成(Go 工具链保留在 .tools/goroot)"
        ;;
    toolchain)
        "$GO" version
        log "GOROOT=$GOROOT"
        ;;
    -h | --help | help)
        sed -n '2,/^# 环境变量/p' "$0" | sed 's/^# \{0,1\}//'
        ;;
    *)
        die "未知参数: $1(可用: build | test | vet | clean | toolchain)"
        ;;
esac
