#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$ROOT/out/tests"
for OPT in 0 2; do
  # Also compile the production file independently (test includes cannot mask
  # a missing production header or declaration).
  g++ -std=c++17 -ffreestanding -fno-exceptions -fno-rtti \
    -Wall -Wextra -Werror -Wno-missing-field-initializers -fshort-wchar "-O$OPT" \
    -I "$ROOT/edk2/MdePkg/Include" -I "$ROOT/edk2/MdePkg/Include/X64" \
    -c "$ROOT/MyPkg/Application/NVMe/InfoFetch.cpp" \
    -o "$ROOT/out/tests/nvme-info-fetch-O$OPT.o"
  g++ -x c++ -std=c++17 -fno-exceptions -fno-rtti \
    -Wall -Wextra -Werror -Wno-missing-field-initializers -fshort-wchar -g "-O$OPT" \
    -fsanitize=address,undefined -fno-omit-frame-pointer \
    -I "$ROOT/edk2/MdePkg/Include" -I "$ROOT/edk2/MdePkg/Include/X64" \
    "$ROOT/tests/nvme-info-fetch-test.c" "$ROOT/MyPkg/Application/Util/ValueAccess.cpp" \
    -o "$ROOT/out/tests/nvme-info-fetch-test-O$OPT"
  "$ROOT/out/tests/nvme-info-fetch-test-O$OPT"
done
