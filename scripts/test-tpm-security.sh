#!/usr/bin/env bash
# Mock + private Unix-socket swtpm only. Never opens a physical TPM.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/out/tests/tpm-security"
mkdir -p "$OUT"
INC=(-I "$ROOT/edk2/MdePkg/Include" -I "$ROOT/edk2/MdePkg/Include/X64")
FLAGS=(-std=c++17 -ffreestanding -fno-exceptions -fno-rtti
       -Wall -Wextra -Werror -fshort-wchar -g)
SOURCES=("$ROOT/MyPkg/Application/Util/ValueAccess.cpp"
         "$ROOT/MyPkg/Application/TPM/TPMBlob.cpp"
         "$ROOT/MyPkg/Application/TPM/TPMCommand.cpp" "$ROOT/MyPkg/Application/TPM/TPMSecurity.cpp")
g++ "${FLAGS[@]}" "${INC[@]}" -fsanitize=address,undefined -fno-omit-frame-pointer \
    "${SOURCES[@]}" "$ROOT/tests/tpm-security-wire-test.cpp" -o "$OUT/wire-test"
"$OUT/wire-test"
g++ "${FLAGS[@]}" "${INC[@]}" -D_DEFAULT_SOURCE -fPIC -shared -Wl,-z,defs \
    "${SOURCES[@]}" "$ROOT/tests/tpm-security-swtpm-host.cpp" -o "$OUT/swtpm.so"
python3 "$ROOT/scripts/test-tpm-security-swtpm.py"
