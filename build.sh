#!/usr/bin/env bash
# build.sh — ascan 构建脚本
#
# 用法:
#   ./build.sh              # 版本号取自仓库根 VERSION 文件，构建 ascan.exe
#   ./build.sh 2.3.1        # 显式指定版本号
#   VERSION=x.y.z ./build.sh
#
# 版本注入: -ldflags "-X ascan/internal/config.version=... -X ascan/Common.version=..."
# 交叉编译: GOOS=linux GOARCH=amd64 ./build.sh（输出名仍为 OUTPUT 指定值）
#
# 说明: 本脚本只用 bash 内建命令（read/printf/参数展开），不依赖 coreutils。
set -euo pipefail

VERSION="${1:-${VERSION:-}}"
if [ -z "$VERSION" ]; then
    if [ -f VERSION ]; then
        read -r VERSION < VERSION
        VERSION="${VERSION%$'\r'}"          # 去 CR（防 CRLF）
        VERSION="${VERSION#"${VERSION%%[![:space:]]*}"}"
        VERSION="${VERSION%"${VERSION##*[![:space:]]}"}"
    else
        VERSION="dev"
    fi
fi

OUTPUT="${OUTPUT:-ascan.exe}"

# go 不在 PATH 时：先用 python 定位（可靠），再试常见安装路径（兼容 Git Bash 与 Cygwin 映射）
GO_BIN="${GO_BIN:-}"
if [ -z "$GO_BIN" ]; then
    if command -v go >/dev/null 2>&1; then
        GO_BIN="go"
    else
        GO_BIN="$(python -c "import shutil;print((shutil.which('go') or '').replace(chr(92),'/'))" 2>/dev/null || true)"
        [ -n "$GO_BIN" ] || GO_BIN=""
    fi
fi
if [ -z "$GO_BIN" ]; then
    for c in \
        /d/Go/bin/go.exe /cygdrive/d/Go/bin/go.exe D:/Go/bin/go.exe \
        /c/Go/bin/go.exe /cygdrive/c/Go/bin/go.exe C:/Go/bin/go.exe \
        "/c/Program Files/Go/bin/go.exe" "/cygdrive/c/Program Files/Go/bin/go.exe" "/c/Program Files/Go/bin/go.exe" \
        "/c/Program Files (x86)/Go/bin/go.exe" "/cygdrive/c/Program Files (x86)/Go/bin/go.exe" "/c/Program Files (x86)/Go/bin/go.exe"; do
        if [ -x "$c" ]; then
            GO_BIN="$c"
            break
        fi
    done
fi
if [ -z "$GO_BIN" ]; then
    echo "ERROR: go not found in PATH or common install locations" >&2
    exit 1
fi

# 构建时间（bash 内建 printf，UTC）
TZ=UTC printf -v BUILD_DATE '%(%Y-%m-%dT%H:%M:%SZ)T' -1 2>/dev/null || BUILD_DATE="unknown"

echo "==> version = ${VERSION}"
echo "==> build   = ${BUILD_DATE}"
echo "==> output  = ${OUTPUT}"
echo "==> go      = ${GO_BIN}"

"$GO_BIN" build -buildvcs=false -trimpath \
    -ldflags "-s -w -X 'ascan/internal/config.version=${VERSION}' -X 'ascan/Common.version=${VERSION}'" \
    -o "${OUTPUT}" ./cmd/ascan

echo "==> done: ${OUTPUT} (v${VERSION})"
