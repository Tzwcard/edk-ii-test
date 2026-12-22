#!/usr/bin/env python3
"""TPMCommand/TPMSecurity against a private swtpm socket, never a host TPM."""
import ctypes as c
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "out/tests/tpm-security"
for tool in ("swtpm", "tpm2_createprimary", "tpm2_load", "tpm2_unseal",
             "tpm2_flushcontext", "tpm2_startauthsession", "tpm2_policypcr", "tpm2_policycommandcode"):
    if not shutil.which(tool):
        raise SystemExit(f"Missing test dependency: {tool}")
lib = c.CDLL(str(OUT / "swtpm.so"))
lib.HostConnect.argtypes, lib.HostConnect.restype = [c.c_char_p], c.c_int
lib.HostBanks.argtypes = [c.c_uint32]
lib.HostFailFlushAfter.argtypes = [c.c_uint]
lib.HostReadPcr.argtypes = [c.c_uint32, c.c_void_p, c.POINTER(c.c_uint32)]
lib.HostExtendPcr.argtypes = [c.c_uint32, c.c_void_p, c.POINTER(c.c_uint32)]
lib.HostSeal.argtypes = [c.c_uint32, c.c_void_p, c.c_size_t, c.c_void_p,
                        c.POINTER(c.c_size_t), c.POINTER(c.c_uint32)]
lib.HostSealForPcrDigest.argtypes = [
    c.c_uint32, c.c_void_p, c.c_size_t, c.c_void_p, c.c_void_p,
    c.POINTER(c.c_size_t), c.POINTER(c.c_uint32)]
lib.HostUnseal.argtypes = [c.c_uint32, c.c_void_p, c.c_size_t, c.c_void_p,
                          c.POINTER(c.c_size_t), c.POINTER(c.c_uint32)]
for name in ("HostReadPcr", "HostExtendPcr", "HostSeal", "HostSealForPcrDigest", "HostUnseal"):
    getattr(lib, name).restype = c.c_uint64
ERROR = 1 << 63
EXPECTED = b"TPMSecurity PCR15 test\0"
rc = c.c_uint32()


def read_pcr(index):
    digest = c.create_string_buffer(32)
    assert lib.HostReadPcr(index, digest, c.byref(rc)) == 0, hex(rc.value)
    return digest.raw


def extend(index, label):
    old = read_pcr(index)
    digest = hashlib.sha256(label).digest()
    before = lib.HostExtends()
    assert lib.HostExtendPcr(index, digest, c.byref(rc)) == 0, hex(rc.value)
    assert lib.HostExtends() == before + 1
    assert read_pcr(index) == hashlib.sha256(old + digest).digest()


def seal(mask):
    record = c.create_string_buffer(2200)
    size = c.c_size_t(len(record))
    before = lib.HostExtends()
    assert lib.HostSeal(mask, EXPECTED, len(EXPECTED), record, c.byref(size), c.byref(rc)) == 0, hex(rc.value)
    assert lib.HostExtends() == before  # no implicit PCR mutation
    saved = record.raw[:size.value]
    assert saved[:8] == b"TPMSEAL1" and struct.unpack_from("<I", saved, 8)[0] == 1
    assert struct.unpack_from("<I", saved, 36)[0] == mask
    return saved


def unseal(mask, record, capacity=128, expected_status=0):
    output = c.create_string_buffer(b"X" * 128, 128)
    size = c.c_size_t(capacity)
    before = lib.HostExtends()
    status = lib.HostUnseal(mask, record, len(record), output, c.byref(size), c.byref(rc))
    assert status == expected_status, (hex(status), hex(rc.value))
    assert lib.HostExtends() == before
    if status == 0:
        assert output.raw[:size.value] == EXPECTED
    elif status == ERROR | 5:
        assert size.value == len(EXPECTED) and output.raw == bytes(capacity) + b"X" * (128 - capacity)
    else:
        assert size.value == 0 and output.raw == bytes(capacity) + b"X" * (128 - capacity)


with tempfile.TemporaryDirectory(prefix="tpm-security-", dir="/dev/shm") as directory:
    temp = Path(directory)
    state = temp / "state"
    state.mkdir()
    server, control = temp / "tpm.sock", temp / "tpm.sock.ctrl"
    with (OUT / "swtpm.log").open("wb") as log:
        emulator = subprocess.Popen([
            "swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state}",
            "--ctrl", f"type=unixio,path={control}", "--server", f"type=unixio,path={server}",
            "--flags", "not-need-init,startup-clear",
        ], stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 10
            while not server.exists():
                if emulator.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("private swtpm startup failed")
                time.sleep(0.05)
            assert lib.HostConnect(os.fsencode(server)) == 1
            lib.HostBanks(0)
            calls = lib.HostCalls()
            digest = c.create_string_buffer(32)
            assert lib.HostReadPcr(15, digest, c.byref(rc)) == ERROR | 3
            assert lib.HostExtendPcr(15, bytes(32), c.byref(rc)) == ERROR | 3
            assert lib.HostCalls() == calls
            lib.HostBanks(2)
            for index in (0, 7, 15, 23):
                extend(index, b"firmware-initial-marker")  # A
                extend(index, b"unseal-entry-marker")      # B
                mask = 1 << index
                record = seal(mask)
                unseal(mask, record)
                unseal(mask, record, 4, ERROR | 5)
                # 保持记录格式有效，仅修改 public/private 的内容，交由真实 TPM2_Load 校验。
                name_size, public_size, private_size = struct.unpack_from("<III", record, 24)
                public_start = 40 + name_size
                private_start = public_start + public_size
                assert private_start + private_size == len(record)
                for position in (private_start - 1, len(record) - 1):
                    corrupted = bytearray(record)
                    corrupted[position] ^= 1
                    before_unseals = lib.HostUnseals()
                    unseal(mask, bytes(corrupted), expected_status=ERROR | 7)
                    assert rc.value not in (0, 0xFFFFFFFF)
                    assert lib.HostUnseals() == before_unseals
                calls = lib.HostCalls()
                unseal(1 << ((index + 1) % 24), record, expected_status=ERROR | 2)
                assert lib.HostCalls() == calls
                for version in (2, 3, 4):
                    invalid = bytearray(record)
                    struct.pack_into("<I", invalid, 8, version)
                    unseal(mask, bytes(invalid), expected_status=ERROR | 33)
                assert lib.HostCalls() == calls  # rejected by Decode, no TPM command
                extend((index + 1) % 24, b"unselected-PCR")
                unseal(mask, record)
                creates, unseals = lib.HostCreates(), lib.HostUnseals()
                extend(index, b"window-closed-marker")     # C
                unseal(mask, record, expected_status=ERROR | 26)
                assert (lib.HostCreates(), lib.HostUnseals()) == (creates, unseals)
                print(f"PASS: SHA256 PCR{index} A->B Seal/Unseal ->C rejection, exact Extend hash, v1-only records.")
            print("PASS: modified public/private payloads rejected by TPM2_Load without an outer checksum.")
            mask = (1 << 7) | (1 << 15)
            record = seal(mask)
            unseal(mask, record)
            flushes = lib.HostFlushes()
            lib.HostFailFlushAfter(1)
            unseal(mask, record, expected_status=ERROR | 18)  # cleanup timeout wipes released plaintext
            assert lib.HostFlushes() == flushes + 3  # still cleans object and parent after first error
            failed_record = c.create_string_buffer(b"X" * 2200, 2200)
            failed_size = c.c_size_t(2200)
            creates = lib.HostCreates()
            lib.HostFailFlushAfter(1)
            assert lib.HostSeal(mask, EXPECTED, len(EXPECTED), failed_record,
                                c.byref(failed_size), c.byref(rc)) == ERROR | 18
            assert failed_record.raw == b"X" * 2200 and lib.HostCreates() == creates
            print("PASS: cleanup fault injection retains failure, wipes Unseal output and attempts remaining flushes.")
            extend(14, b"not-in-selection")
            unseal(mask, record)

            # Independent tpm2-tools interoperability on the same PRIVATE socket.
            name_size, public_size, private_size = struct.unpack_from("<III", record, 24)
            public_start = 40 + name_size
            public = record[public_start:public_start + public_size]
            private = record[public_start + public_size:]
            assert len(private) == private_size
            (temp / "public.bin").write_bytes(public)
            (temp / "private.bin").write_bytes(private)
            lib.HostDisconnect()
            tcti = f"swtpm:path={server}"

            def run(tool, *args, check=True):
                result = subprocess.run([tool, "-T", tcti, *map(str, args)], capture_output=True)
                if check and result.returncode:
                    raise RuntimeError(result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace"))
                return result

            run("tpm2_createprimary", "-C", "o", "-g", "sha256", "-G", "rsa2048:aes128cfb",
                "-a", "0x30472", "-c", temp / "parent.ctx")
            run("tpm2_flushcontext", "-t")
            run("tpm2_load", "-C", temp / "parent.ctx", "-u", temp / "public.bin",
                "-r", temp / "private.bin", "-c", temp / "object.ctx")
            run("tpm2_flushcontext", "-t")
            bypass = run("tpm2_unseal", "-c", temp / "object.ctx", "-o", temp / "bypass", check=False)
            assert bypass.returncode != 0
            assert not (temp / "bypass").exists() or (temp / "bypass").stat().st_size == 0
            run("tpm2_flushcontext", "-t")
            run("tpm2_startauthsession", "--policy-session", "-S", temp / "policy.ctx")
            run("tpm2_policypcr", "-S", temp / "policy.ctx", "-l", "sha256:7,15")
            run("tpm2_policycommandcode", "-S", temp / "policy.ctx",
                "-L", temp / "policy.digest", "TPM2_CC_Unseal")
            assert (temp / "policy.digest").read_bytes() == public[12:44]
            run("tpm2_unseal", "-c", temp / "object.ctx", "-p", f"session:{temp / 'policy.ctx'}",
                "-o", temp / "plain")
            assert (temp / "plain").read_bytes() == EXPECTED
            run("tpm2_flushcontext", "-t")
            run("tpm2_flushcontext", "-l")
            run("tpm2_flushcontext", "-s")
            assert lib.HostConnect(os.fsencode(server)) == 1
            extend(7, b"PCR7-changed")
            unseal(mask, record, expected_status=ERROR | 26)
            record = seal(mask)
            unseal(mask, record)
            extend(15, b"PCR15-changed")
            unseal(mask, record, expected_status=ERROR | 26)
            print("PASS: PCR7+15 policy, either selected PCR changing rejects; unselected PCR does not.")
            print("PASS: tpm2-tools SHA256:7,15 digest/unseal interoperability; no empty-password bypass.")
            # 当前 PCR15 已改变，在此状态封存到下一次启动预期的 B，不重置或扩展当前 PCR。
            firmware_digest = hashlib.sha256(b"forward-firmware-A").digest()
            enter_digest = hashlib.sha256(b"forward-enter-B").digest()
            expected_a = hashlib.sha256(bytes(32) + firmware_digest).digest()
            expected_b = hashlib.sha256(expected_a + enter_digest).digest()
            before_pcr, before_extends = read_pcr(15), lib.HostExtends()
            assert before_pcr != expected_b
            forward_records = []
            for forward_mask, values in (
                (1 << 15, expected_b), ((1 << 7) | (1 << 15), bytes(32) + expected_b)):
                forward_buffer = c.create_string_buffer(2200)
                forward_size = c.c_size_t(len(forward_buffer))
                assert lib.HostSealForPcrDigest(
                    forward_mask, EXPECTED, len(EXPECTED), hashlib.sha256(values).digest(),
                    forward_buffer, c.byref(forward_size), c.byref(rc)) == 0, hex(rc.value)
                forward_record = forward_buffer.raw[:forward_size.value]
                forward_records.append((forward_mask, forward_record))
                assert lib.HostExtends() == before_extends and read_pcr(15) == before_pcr
                unseal(forward_mask, forward_record, expected_status=ERROR | 26)
            # 仅重启本测试的私有 swtpm，保留其持久对象种子，模拟下一次平台启动。
            lib.HostDisconnect()
            emulator.terminate()
            emulator.wait(timeout=5)
            for path in (server, control):
                path.unlink(missing_ok=True)
            emulator = subprocess.Popen([
                "swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state}",
                "--ctrl", f"type=unixio,path={control}", "--server", f"type=unixio,path={server}",
                "--flags", "not-need-init,startup-clear",
            ], stdout=log, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 10
            while not server.exists():
                if emulator.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("private swtpm restart failed")
                time.sleep(0.05)
            assert lib.HostConnect(os.fsencode(server)) == 1
            assert read_pcr(15) == bytes(32)
            assert lib.HostExtendPcr(15, firmware_digest, c.byref(rc)) == 0
            assert read_pcr(15) == expected_a
            for forward_mask, forward_record in forward_records:
                unseal(forward_mask, forward_record, expected_status=ERROR | 26)
            assert lib.HostExtendPcr(15, enter_digest, c.byref(rc)) == 0
            assert read_pcr(15) == expected_b
            for forward_mask, forward_record in forward_records:
                unseal(forward_mask, forward_record)
            extend(7, b"forward-PCR7-changed")
            unseal(*forward_records[0])
            unseal(*forward_records[1], expected_status=ERROR | 26)
            extend(15, b"forward-close-C")
            for forward_mask, forward_record in forward_records:
                unseal(forward_mask, forward_record, expected_status=ERROR | 26)
            print("PASS: forward seal leaves PCR unchanged; restart -> A denial -> B Unseal -> C denial.")
        finally:
            lib.HostDisconnect()
            emulator.terminate()
            try:
                emulator.wait(timeout=5)
            except subprocess.TimeoutExpired:
                emulator.kill()
                emulator.wait()
print("Only private swtpm sockets used. No physical TPM, firmware PCR or motherboard NVRAM was accessed.")
