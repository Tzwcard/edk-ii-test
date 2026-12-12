#!/usr/bin/env bash
# 仅编译链接，不执行 EFI，不访问设备。
set -eo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/env.sh"
set -u
OUT="$ROOT/out/tests/boot-security"
mkdir -p "$OUT"
for TARGET in DEBUG RELEASE; do
    if ! build -p tests/boot-security/Link.dsc -a X64 -t GCC -b "$TARGET" -n 2 \
        > "$OUT/edk-$TARGET.log" 2>&1; then
        tail -n 100 "$OUT/edk-$TARGET.log"
        exit 1
    fi
    for APP in SealSecret Unlocker; do
        test -s "$ROOT/Build/BootSecurityLink/${TARGET}_GCC/X64/$APP.efi"
    done
    echo "PASS: SealSecret/Unlocker $TARGET X64 GCC compile/link (EFI not executed)."
done
