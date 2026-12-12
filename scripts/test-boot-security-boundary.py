#!/usr/bin/env python3
"""检查产品 INF、实际头文件依赖及无裁剪目标文件，禁止工厂代码进入 Unlocker。"""
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "MyPkg/Application"
OUT = ROOT / "out/tests/boot-security/boundary"
FACTORY = APP / "SealSecret-DoNotShipToUEFI"
FLAGS = [
    "-std=c++17", "-ffreestanding", "-fno-exceptions", "-fno-rtti",
    "-fshort-wchar", "-DMDEPKG_NDEBUG", "-O0", "-fno-lto",
    "-Wall", "-Wextra", "-Werror",
]
for include in ("MdePkg/Include", "MdePkg/Include/X64", "SecurityPkg/Include", "CryptoPkg/Include"):
    FLAGS += ["-I", str(ROOT / "edk2" / include)]

for platform in [*(ROOT / "MyPkg").glob("*.dsc"), *(ROOT / "MyPkg").glob("*.fdf")]:
    active = "\n".join(line.split("#", 1)[0] for line in platform.read_text().splitlines())
    assert "SealSecret-DoNotShipToUEFI" not in active, platform
print("PASS: production package DSC/FDF does not reference the factory application.")

for name, directory in (("Unlocker", APP / "Unlocker"), ("SealSecret", FACTORY)):
    sources = []
    section = ""
    for line in (directory / f"{name}.inf").read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith("["):
            section = line.lower()
        elif line and section == "[sources]":
            sources.append((directory / line).resolve())
    assert sources and all(source.is_file() for source in sources)
    if name == "Unlocker":
        assert all(not source.is_relative_to(FACTORY) for source in sources), sources
    output = OUT / name
    output.mkdir(parents=True, exist_ok=True)
    objects = []
    for index, source in enumerate(sources):
        obj = output / f"{index}-{source.stem}.o"
        dep = obj.with_suffix(".d")
        subprocess.run(
            ["g++", *FLAGS, "-MMD", "-MF", str(dep), "-c", str(source), "-o", str(obj)],
            check=True,
        )
        if name == "Unlocker":
            assert "SealSecret-DoNotShipToUEFI" not in dep.read_text(), dep
        objects.append(str(obj))
    combined = output / f"{name}-uncropped.o"
    subprocess.run(["g++", "-r", "-fno-lto", *objects, "-o", str(combined)], check=True)
    symbols = subprocess.check_output(["nm", "-C", str(combined)], text=True)
    (output / "symbols.txt").write_text(symbols)
    factory_symbols = re.findall(r".*(?:GenSecretUser|RunSealSecret|RunFactory).*", symbols)
    if name == "Unlocker":
        assert not factory_symbols, factory_symbols
        assert "RunUnlocker(" in symbols and "DerivePassword(" in symbols
    else:
        assert "GenSecretUser(" in symbols and "RunSealSecret(" in symbols
        assert "RunUnlocker(" not in symbols and "DerivePassword(" not in symbols
    print(f"PASS: {name} INF, header dependencies and unoptimized/no-LTO/no-GC object boundary.")

print("Only compiles and partially links host objects; no EFI or device operation is executed.")
