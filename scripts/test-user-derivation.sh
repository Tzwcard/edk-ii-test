#!/usr/bin/env bash
# 仅计算测试数据，不接入应用，不访问设备。
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/out/tests/user-derivation"
mkdir -p "$OUT"
INC=(-I "$ROOT/edk2/MdePkg/Include" -I "$ROOT/edk2/MdePkg/Include/X64"
     -I "$ROOT/edk2/SecurityPkg/Include"
     -I "$ROOT/edk2/CryptoPkg/Include")
FLAGS=(-Wall -Wextra -Werror -fshort-wchar -DMDEPKG_NDEBUG -g -fPIC)
CRYPT="$ROOT/edk2/CryptoPkg/Library/BaseCryptLib"
for SOURCE in Hmac/CryptHmac Pk/CryptPkcs5Pbkdf2; do
    gcc -std=c11 "${FLAGS[@]}" "${INC[@]}" -I "$ROOT/tests/user-derivation/include" \
        -Wno-deprecated-declarations -DHmacSha256All=RealHmacSha256All \
        -DPkcs5HashPassword=RealPkcs5HashPassword \
        -c "$CRYPT/$SOURCE.c" -o "$OUT/$(basename "$SOURCE").o"
done
CXX=(-std=c++17 -ffreestanding -fno-exceptions -fno-rtti)
# UserPassword 独立编译，不启用 MD5，不引用工厂头文件。
g++ "${CXX[@]}" "${FLAGS[@]}" "${INC[@]}" -MMD -MF "$OUT/UserPassword.d" \
    -c "$ROOT/MyPkg/Application/DataProcess/UserPassword.cpp" -o "$OUT/UserPassword.o"
g++ "${CXX[@]}" "${FLAGS[@]}" "${INC[@]}" \
    -c "$ROOT/MyPkg/Application/Util/ValueAccess.cpp" -o "$OUT/ValueAccess.o"
g++ "${CXX[@]}" "${FLAGS[@]}" "${INC[@]}" \
    -c "$ROOT/MyPkg/Application/SealSecret-DoNotShipToUEFI/UserSecret.cpp" -o "$OUT/UserSecret.o"
g++ -std=c++17 "${FLAGS[@]}" "${INC[@]}" \
    -c "$ROOT/tests/user-derivation/Host.cpp" -o "$OUT/Host.o"
g++ -shared -Wl,-z,defs "$OUT/UserPassword.o" "$OUT/UserSecret.o" "$OUT/Host.o" "$OUT/ValueAccess.o" \
    "$OUT/CryptHmac.o" "$OUT/CryptPkcs5Pbkdf2.o" -lcrypto -o "$OUT/derivation.so"
python3 "$ROOT/scripts/test-user-derivation.py"

SAN="$OUT/sanitizer"
mkdir -p "$SAN"
SANFLAGS=(-fsanitize=address,undefined -fno-omit-frame-pointer)
for SOURCE in Hmac/CryptHmac Pk/CryptPkcs5Pbkdf2; do
    gcc -std=c11 "${FLAGS[@]}" "${SANFLAGS[@]}" "${INC[@]}" -I "$ROOT/tests/user-derivation/include" \
        -Wno-deprecated-declarations -DHmacSha256All=RealHmacSha256All \
        -DPkcs5HashPassword=RealPkcs5HashPassword \
        -c "$CRYPT/$SOURCE.c" -o "$SAN/$(basename "$SOURCE").o"
done
g++ "${CXX[@]}" "${FLAGS[@]}" "${SANFLAGS[@]}" "${INC[@]}" \
    -c "$ROOT/MyPkg/Application/DataProcess/UserPassword.cpp" -o "$SAN/UserPassword.o"
g++ "${CXX[@]}" "${FLAGS[@]}" "${SANFLAGS[@]}" "${INC[@]}" \
    -c "$ROOT/MyPkg/Application/Util/ValueAccess.cpp" -o "$SAN/ValueAccess.o"
g++ "${CXX[@]}" "${FLAGS[@]}" "${SANFLAGS[@]}" "${INC[@]}" \
    -c "$ROOT/MyPkg/Application/SealSecret-DoNotShipToUEFI/UserSecret.cpp" -o "$SAN/UserSecret.o"
g++ -std=c++17 "${FLAGS[@]}" "${SANFLAGS[@]}" "${INC[@]}" \
    "$ROOT/tests/user-derivation/Host.cpp" \
    "$ROOT/tests/user-derivation/Native.cpp" "$SAN/UserPassword.o" "$SAN/UserSecret.o" "$SAN/ValueAccess.o" \
    "$SAN/CryptHmac.o" "$SAN/CryptPkcs5Pbkdf2.o" \
    -lcrypto -o "$SAN/test"
"$SAN/test"
