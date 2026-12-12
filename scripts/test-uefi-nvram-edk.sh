#!/usr/bin/env bash
# Compile/link only. Never executes EFI or reads/writes motherboard variables.
set -eo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/env.sh"
set -u
OUT="$ROOT/out/tests/uefi-nvram"
mkdir -p "$OUT"
for TARGET in DEBUG RELEASE; do
    if ! build -p tests/uefi-nvram/Link.dsc -a X64 -t GCC -b "$TARGET" -n 2 \
        > "$OUT/edk-$TARGET.log" 2>&1; then
        tail -n 100 "$OUT/edk-$TARGET.log"
        exit 1
    fi
    test -s "$ROOT/Build/UefiNvramLink/${TARGET}_GCC/X64/UefiNvramLink.efi"
    echo "PASS: UEFI NVRAM $TARGET X64 GCC compile/link (EFI not executed)."
done
