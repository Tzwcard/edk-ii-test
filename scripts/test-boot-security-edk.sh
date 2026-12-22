#!/usr/bin/env bash
# 仅编译链接，不执行 EFI，不访问设备。
set -eo pipefail
REBUILD=0
TARGETS=(DEBUG RELEASE)
while [[ $# -gt 0 ]]; do
    case "$1" in
    --rebuild) REBUILD=1; shift ;;
    --target)
        case "${2:-}" in
            DEBUG|RELEASE) TARGETS=("$2"); shift 2 ;;
            *) echo "--target requires DEBUG or RELEASE" >&2; exit 2 ;;
        esac
        ;;
    --help|-h)
        echo "Usage: bash scripts/test-boot-security-edk.sh [--rebuild] [--target DEBUG|RELEASE]"
        echo "Default: incremental build; unchanged EFI files retain their timestamps."
        echo "--rebuild: clean only the two application modules, preserving library build caches."
        exit 0
        ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/env.sh"
set -u
OUT="$ROOT/out/tests/boot-security"
mkdir -p "$OUT"
for TARGET in "${TARGETS[@]}"; do
    declare -A BEFORE=()
    for APP in SealSecret Unlocker; do
        EFI="$ROOT/Build/BootSecurityLink/${TARGET}_GCC/X64/$APP.efi"
        BEFORE[$APP]="$(if [[ -f "$EFI" ]]; then sha256sum "$EFI" | cut -d ' ' -f 1; fi)"
    done
    if [[ "$REBUILD" == 1 ]]; then
        # build -m ... clean 也会清理依赖库，不能用于只重建应用。
        # 直接调用模块 makefile 的 clean；该目标不包含 gen_libs/cleanlib。
        for MODULE in \
            MyPkg/Application/SealSecret-DoNotShipToUEFI/SealSecret.inf \
            MyPkg/Application/Unlocker/Unlocker.inf; do
            MODULE_DIR="$ROOT/Build/BootSecurityLink/${TARGET}_GCC/X64/${MODULE%.inf}"
            if [[ ! -f "$MODULE_DIR/GNUmakefile" ]]; then
                continue # 首次构建，没有应用缓存需要清理。
            fi
            if ! make -C "$MODULE_DIR" -f GNUmakefile clean \
                >> "$OUT/edk-clean-$TARGET.log" 2>&1; then
                tail -n 100 "$OUT/edk-clean-$TARGET.log"
                exit 1
            fi
        done
    fi
    if ! build -p tests/boot-security/Link.dsc -a X64 -t GCC -b "$TARGET" -n 2 \
        > "$OUT/edk-$TARGET.log" 2>&1; then
        tail -n 100 "$OUT/edk-$TARGET.log"
        exit 1
    fi
    for APP in SealSecret Unlocker; do
        EFI="$ROOT/Build/BootSecurityLink/${TARGET}_GCC/X64/$APP.efi"
        test -s "$EFI"
        # 检查最终 EFI 的日志，而不只检查文件存在。
        python3 - "$TARGET" "$EFI" <<'PY'
import pathlib
import sys

target, filename = sys.argv[1:]
artifact = pathlib.Path(filename)
data = artifact.read_bytes()
app = artifact.stem
directory = "SealSecret-DoNotShipToUEFI" if app == "SealSecret" else "Unlocker"
module = artifact.parent / "MyPkg" / "Application" / directory / app
libraries = (module / "OUTPUT/static_library_files.lst").read_text()
if target == "DEBUG":
    assert "UefiDebugLibConOut" in libraries, (filename, "missing console DebugLib")
    assert "BaseDebugLibNull" not in libraries, (filename, "null DebugLib still linked")
else:
    assert "BaseDebugLibNull" in libraries, (filename, "unexpected RELEASE DebugLib")
markers = (
    b"BootSecurity: TCG2 unavailable; handoff blocked.",
    b"BootSecurity: operation=%r, phase=%r; handoff blocked.",
    b"BootSecurity: operation=%r; PCR15 phase closed.",
)
for marker in markers:
    assert (marker in data) == (target == "DEBUG"), (target, filename, marker)
print(f"PASS: {target} EFI log markers {'present' if target == 'DEBUG' else 'absent'}.")
PY
        HASH="$(sha256sum "$EFI" | cut -d ' ' -f 1)"
        if [[ "$HASH" == "${BEFORE[$APP]}" ]]; then
            echo "UNCHANGED: $TARGET $APP (same content; incremental builds may reuse the existing EFI)."
        else
            echo "UPDATED: $TARGET $APP"
        fi
        echo "  $EFI"
        stat --printf='  Modified: %y; size: %s bytes\n' "$EFI"
        echo "  SHA256: $HASH"
    done
    echo "PASS: SealSecret/Unlocker $TARGET X64 GCC compile/link (EFI not executed)."
done
