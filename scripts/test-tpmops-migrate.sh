#!/usr/bin/env bash
# Tests only the migrated implementation; never links the original TpmSeal.c.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/out/tests/tpmops-migrate"
mkdir -p "$OUT"
INC=(-I "$ROOT/edk2/MdePkg/Include" -I "$ROOT/edk2/MdePkg/Include/X64"
     -I "$ROOT/MyPkg/ProofOfConcept/TPMOps")
COMMON=(-Wall -Wextra -Werror -fshort-wchar -g)
CXX=(-std=c++17 -ffreestanding -fno-exceptions -fno-rtti)
SAN=(-fsanitize=address,undefined -fno-omit-frame-pointer)
MIGRATE="$ROOT/MyPkg/Application/TPM/TpmOps-Migrate.cpp"
ADAPTER="$ROOT/tests/tpmops-migrate-adapter.cpp"

g++ "${CXX[@]}" "${COMMON[@]}" "${SAN[@]}" "${INC[@]}" \
    "$MIGRATE" "$ROOT/tests/tpmops-migrate-wire-test.cpp" -o "$OUT/wire-test"
"$OUT/wire-test"

gcc -std=c11 -D_DEFAULT_SOURCE "${COMMON[@]}" "${INC[@]}" -fPIC \
    -c "$ROOT/tests/tpmops-swtpm-host.c" -o "$OUT/swtpm-host.o"
g++ "${CXX[@]}" "${COMMON[@]}" "${INC[@]}" -fPIC -shared -Wl,-z,defs \
    "$MIGRATE" "$ADAPTER" "$OUT/swtpm-host.o" -o "$OUT/swtpm.so"
for PCR in 0 7 23; do
    TPMOPS_TEST_LIBRARY="$OUT/swtpm.so" TPMOPS_TEST_PCR="$PCR" \
        python3 "$ROOT/scripts/test-tpmops-pcr0.py"
done
echo "PASS: migrated C++ implementation (original C implementation not linked)."
