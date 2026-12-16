#!/bin/sh
# 构建带版本号的 RocoWallhack-v<版本>.exe(正式版)和 RocoWallhack-debug-v<版本>.exe(调试版)。
# 版本号每次构建自动 +1(补丁位),存在 version.txt;首次构建从 main.go 的默认值开始。
set -eu
cd "$(dirname "$0")"

# ver_gt A B:A 的版本号是否大于 B(逐段比较,缺失的段按 0 算)。
ver_gt() {
    awk -v a="$1" -v b="$2" 'BEGIN{
        n=split(a,x,"."); m=split(b,y,"."); k=(n>m?n:m);
        for(i=1;i<=k;i++){p=(i<=n?x[i]:0)+0; q=(i<=m?y[i]:0)+0;
            if(p>q) exit 0; if(p<q) exit 1}
        exit 1
    }'
}

BASE=$(sed -n 's/^var version = "\(.*\)"$/\1/p' main.go)
[ -n "$BASE" ] || BASE=0.0.0
if [ -f version.txt ]; then
    SAVED=$(cat version.txt 2>/dev/null || true)
    # version.txt 和 main.go 哪个大就用哪个(手动改大版本也不会被旧文件压回去)
    if [ -n "$SAVED" ] && ver_gt "$SAVED" "$BASE"; then
        BASE=$SAVED
    fi
fi

# 补丁位 +1
MAJOR=${BASE%.*}
MINOR=${BASE##*.}
case "$MINOR" in
    ''|*[!0-9]*) VER="$BASE.1" ;;
    *)          VER="$MAJOR.$((MINOR + 1))" ;;
esac
printf '%s\n' "$VER" > version.txt
echo "版本号: $BASE -> $VER"

OUT="RocoWallhack-v${VER}.exe"
DEBUG_OUT="RocoWallhack-debug-v${VER}.exe"

# exe 资源(图标 + 版本信息)
if command -v go-winres >/dev/null 2>&1; then
    go-winres simply --icon appicon.ico --product-name "RocoWallhack" \
        --file-description "RocoWallhack v${VER}" \
        --product-version "${VER}.0" --file-version "${VER}.0" >/dev/null
fi

# 正式版:单只精灵卡片;PVP 不启用;不落盘。
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -mod=vendor -trimpath -tags petinfo_data \
    -ldflags "-H=windowsgui -s -w -X main.version=$VER" -o "$OUT" .

# 调试版:同一个程序,但
#   - 把本次启动抓到的每一条解密消息写到 exe 目录下的 RocoWallhack抓包信息-*.txt;
#   - PVP 对手列表只在这个版本启用;
#   - 窗口/托盘名改成 RocoWallhack-debug,方便和正式版区分。
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -mod=vendor -trimpath -tags petinfo_data \
    -ldflags "-H=windowsgui -X main.debugBuild=1 -X main.appName=RocoWallhack-debug -X main.version=$VER" \
    -o "$DEBUG_OUT" .

# 只保留当前版本:清掉旧版本和以前不带版本号的文件
rm -f RocoWallhack.exe RocoWallhack-debug.exe 大婉透视.exe
for f in RocoWallhack-v*.exe; do
    [ "$f" = "$OUT" ] || rm -f "$f"
done
for f in RocoWallhack-debug-v*.exe; do
    [ "$f" = "$DEBUG_OUT" ] || rm -f "$f"
done
for f in 大婉透视-v*.exe; do
    [ -e "$f" ] || continue
    rm -f "$f"
done
echo "已生成 $OUT 和 $DEBUG_OUT"
