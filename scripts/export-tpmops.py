#!/usr/bin/env python3
"""Export public/private TPM2B blobs; never unseal or access a TPM automatically."""
import argparse
import json
from pathlib import Path
import struct

GUID = "a4e9a95e-5fde-4bcb-9f44-2b487f03395d"
NAME = f"TPMTest-{{{GUID}}}"
root = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser(description=__doc__)
source = parser.add_mutually_exclusive_group()
source.add_argument("--efivar", type=Path,
                    help="efivarfs file, including its 4-byte attribute prefix (default: real TPMTest efivar)")
source.add_argument("--record", type=Path, help="raw TPMWRAP1/2/3 record, WITHOUT efivarfs attributes")
parser.add_argument("--pcr0", action="store_true", help="select the separate PCR0 efivar (record mode is detected from header)")
parser.add_argument("--out", type=Path, default=root / "out/tpmops-export")
args = parser.parse_args()
if args.pcr0:
    NAME = f"TPMTest-PCR0-{{{GUID}}}"

attributes = None
if args.record:
    data = args.record.read_bytes()
else:
    path = args.efivar or Path(f"/sys/firmware/efi/efivars/{NAME}-{GUID}")
    raw = path.read_bytes()
    if len(raw) < 4:
        raise SystemExit("Truncated efivarfs attribute prefix")
    attributes = struct.unpack_from("<I", raw)[0]
    if attributes not in (3, 7):
        raise SystemExit(f"Unexpected attributes: 0x{attributes:08x}")
    data = raw[4:]

if not 40 <= len(data) <= 2200 or data[:8] not in (b"TPMWRAP1", b"TPMWRAP2", b"TPMWRAP3"):
    raise SystemExit("Invalid TPMOps record header/length")
version, header, flags, template, name_len, public_len, private_len, reserved = struct.unpack_from("<8I", data, 8)
pcr0 = data[:8] == b"TPMWRAP2"
pcr_selected = data[:8] == b"TPMWRAP3"
policy_only = pcr0 or pcr_selected
pcr_index = reserved if pcr_selected else 0
if ((version, header, flags, template) !=
        (3 if pcr_selected else 2 if pcr0 else 1, 40, 2 if policy_only else 1, 1) or
        (pcr_selected and not 0 <= pcr_index < 24) or (not pcr_selected and reserved != 0)):
    raise SystemExit("Unsupported record version, flags or parent template")
if name_len != 36 or not 2 <= public_len <= 1024 or not 2 <= private_len <= 1024:
    raise SystemExit("Invalid blob sizes")
if len(data) != 40 + name_len + public_len + private_len:
    raise SystemExit("Truncated or trailing record data")
name = data[40:40 + name_len]
public = data[40 + name_len:40 + name_len + public_len]
private = data[40 + name_len + public_len:]
for label, item in (("name", name), ("public", public), ("private", private)):
    if int.from_bytes(item[:2], "big") + 2 != len(item):
        raise SystemExit(f"Invalid TPM2B size: {label}")
if name[2:4] != b"\x00\x0b":
    raise SystemExit("Parent name is not SHA256")
if policy_only:
    if (len(public) < 48 or public[2:6] != b"\x00\x08\x00\x0b" or
            int.from_bytes(public[6:10], "big") != 0x12 or public[10:12] != b"\x00\x20" or
            public[44:46] != b"\x00\x10" or int.from_bytes(public[46:48], "big") + 48 != len(public)):
        raise SystemExit("Invalid policy-only public area")
    # v3 is a library record, not a declaration of a particular UEFI variable.
    NAME = None if pcr_selected else f"TPMTest-PCR0-{{{GUID}}}"

outputs = {
    "public.bin": public,
    "private.bin": private,
    "parent.name": name[2:],
    "record.bin": data,
    "metadata.json": (json.dumps({
        "variable": NAME, "vendor_guid": GUID, "attributes": attributes,
        "parent_hierarchy": "owner", "parent_template": 1,
        "parent_name": name[2:].hex(), "object_auth_required": not policy_only,
        "pcr_policy": {"bank": "sha256", "pcr": pcr_index, "command": "Unseal", "auth_policy": public[12:44].hex()} if policy_only else None,
    }, indent=2) + "\n").encode(),
}
args.out.mkdir(parents=True, exist_ok=True)
if any((args.out / file).exists() for file in outputs):
    raise SystemExit("Output files already exist; select a fresh --out directory")
for file, content in outputs.items():
    with (args.out / file).open("xb") as stream:
        stream.write(content)
print(f"Exported TPM2B public/private and metadata to {args.out}")
print("No object password or plaintext was exported; no TPM command was sent.")
