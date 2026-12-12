#!/usr/bin/env bash
# 仅主机 mock；不打开 TPM、磁盘、UEFI 变量或固件镜像。
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/out/tests/boot-security"
mkdir -p "$OUT"
g++ -std=c++17 -fno-exceptions -fno-rtti -fshort-wchar -DMDEPKG_NDEBUG \
    -Wall -Wextra -Werror -g -fsanitize=address,undefined -fno-omit-frame-pointer \
    -I "$ROOT/edk2/MdePkg/Include" -I "$ROOT/edk2/MdePkg/Include/X64" \
    -I "$ROOT/edk2/SecurityPkg/Include" -I "$ROOT/edk2/CryptoPkg/Include" \
    "$ROOT/MyPkg/Application/BootSecurity/BootSecurity.cpp" \
    "$ROOT/MyPkg/Application/BootSecurity/Configuration.cpp" \
    "$ROOT/MyPkg/Application/BootSecurity/Entry.cpp" \
    "$ROOT/MyPkg/Application/SealSecret-DoNotShipToUEFI/SealSecretFlow.cpp" \
    "$ROOT/MyPkg/Application/Unlocker/UnlockerFlow.cpp" \
    "$ROOT/MyPkg/Application/TPM/TPMBlob.cpp" \
    "$ROOT/MyPkg/Application/Util/ValueAccess.cpp" \
    "$ROOT/MyPkg/Application/NVRAM/NVRAMCommand.cpp" \
    "$ROOT/MyPkg/Application/NVRAM/UEFINvram.cpp" \
    "$ROOT/tests/boot-security-test.cpp" -lcrypto -o "$OUT/flow-test"
"$OUT/flow-test"
