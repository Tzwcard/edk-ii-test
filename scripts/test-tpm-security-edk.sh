#!/usr/bin/env bash
# Build/link only. Never executes EFI or calls a physical TPM.
set -eo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/env.sh"
set -u
OUT="$ROOT/out/tests/tpm-security"
mkdir -p "$OUT"
for TARGET in DEBUG RELEASE; do
    if ! build -p tests/tpm-security/Link.dsc -a X64 -t GCC -b "$TARGET" -n 2 \
        > "$OUT/edk-$TARGET.log" 2>&1; then
        tail -n 100 "$OUT/edk-$TARGET.log"
        exit 1
    fi
    test -s "$ROOT/Build/TpmSecurityLink/${TARGET}_GCC/X64/TpmSecurityLink.efi"
    echo "PASS: TPM $TARGET X64 GCC compile/link (EFI not executed)."
done
