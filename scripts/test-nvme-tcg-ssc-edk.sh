#!/usr/bin/env bash
# Isolated compile/link only. Never starts an EFI image or accesses a disk.
set -eo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/env.sh"
set -u
OUT="$ROOT/out/tests/nvme-tcg-ssc"
mkdir -p "$OUT"
for TARGET in DEBUG RELEASE; do
    if ! build -p tests/nvme-tcg-ssc/Link.dsc -a X64 -t GCC -b "$TARGET" -n 2 \
        > "$OUT/edk-$TARGET.log" 2>&1; then
        tail -n 100 "$OUT/edk-$TARGET.log"
        exit 1
    fi
    test -s "$ROOT/Build/NvmeTcgSscLink/${TARGET}_GCC/X64/NvmeTcgSscLink.efi"
    echo "PASS: $TARGET X64 GCC isolated EFI compile/link (not executed)."
done
