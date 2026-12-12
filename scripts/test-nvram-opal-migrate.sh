#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/out/tests/nvram-opal-migrate"
mkdir -p "$OUT"
FLAGS=(-Wall -Wextra -Werror -fshort-wchar -DMDEPKG_NDEBUG -g
       -fsanitize=address,undefined -fno-omit-frame-pointer)
INC=(-I "$ROOT/edk2/MdePkg/Include" -I "$ROOT/edk2/MdePkg/Include/X64"
     -I "$ROOT/edk2/SecurityPkg/Include")
for NAME in TcgStorageCore TcgStorageUtil; do
    gcc -std=c11 "${FLAGS[@]}" -Wno-unused-parameter "${INC[@]}" -c \
        "$ROOT/edk2/SecurityPkg/Library/TcgStorageCoreLib/$NAME.c" -o "$OUT/$NAME.o"
done
for SOURCE in Util/ValueAccess NVRAM/NVRAMCommand NVRAM/UEFINvram NVMe/TCGSecurity NVMe/NVMeCommand NVMe/NVMeSecurity; do
    g++ -std=c++17 -ffreestanding -fno-exceptions -fno-rtti "${FLAGS[@]}" "${INC[@]}" \
        -c "$ROOT/MyPkg/Application/$SOURCE.cpp" -o "$OUT/$(basename "$SOURCE").o"
done
# The allocator mocks use host libc, unlike the freestanding production objects.
g++ -std=c++17 -fno-exceptions -fno-rtti "${FLAGS[@]}" "${INC[@]}" \
    "$ROOT/tests/nvram-opal-migrate-test.cpp" "$OUT/NVRAMCommand.o" "$OUT/UEFINvram.o" "$OUT/TCGSecurity.o" "$OUT/NVMeCommand.o" "$OUT/NVMeSecurity.o" \
    "$OUT/ValueAccess.o" "$OUT/TcgStorageCore.o" "$OUT/TcgStorageUtil.o" \
    -o "$OUT/test"
"$OUT/test"
