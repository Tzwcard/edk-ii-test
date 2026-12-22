#!/usr/bin/env python3
"""与用户向量及 Python hashlib/hmac 交叉验证；不访问设备。"""
import ctypes as c
import hashlib
import hmac
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "out/tests/user-derivation"
lib = c.CDLL(str(OUT / "derivation.so"))
class Identity(c.Structure):
    _fields_ = [("Serial", c.c_char * 21), ("Model", c.c_char * 41),
                ("Firmware", c.c_char * 9), ("SecuritySendReceiveSupported", c.c_ubyte)]


lib.HostGenSecret.argtypes = [c.c_void_p, c.c_void_p]
lib.HostGenPassword.argtypes = [c.c_void_p, c.c_void_p, c.c_void_p]
lib.HostIdentityFromFields.argtypes = [c.c_void_p, c.c_void_p, c.c_void_p]
assert lib.HostIdentitySize() == c.sizeof(Identity)
lib.HostGenSecret.restype = lib.HostGenPassword.restype = c.c_uint64
lib.HostReset.argtypes = [c.c_uint]
ERROR = 1 << 63
VECTOR_SECRET = bytes.fromhex("4138d05c3a1dcef528938c145a69a7f47fb079162c93ae5457d60c914e967a79")
VECTOR_PASSWORD = bytes.fromhex("72fad7aa4205b36a0af7ca451a8c99c7b558e07cebea030d1890dc5a01d3bf6d")


def secret_ref(model, serial):
    return hmac.digest(
        hashlib.md5(b"PeroperoGames").digest(),
        model.rstrip(b" ") + serial.rstrip(b" ") + b"PunchOSOGNVMESECRET", "sha256")


def password_ref(secret, model, serial):
    return hashlib.pbkdf2_hmac(
        "sha256", secret, serial.rstrip(b" ") + model.rstrip(b" "), 1048576, 32)


def identity(model, serial):
    assert len(model) <= 40 and len(serial) <= 20
    result = Identity()
    lib.HostIdentityFromFields(model.ljust(40, b" "), serial.ljust(20, b" "), c.byref(result))
    return result


def secret_call(model, serial):
    disk = identity(model, serial)
    output = c.create_string_buffer(32)
    assert lib.HostGenSecret(c.byref(disk), output) == 0
    return output.raw


def password_call(secret, model, serial):
    disk = identity(model, serial)
    output = c.create_string_buffer(32)
    assert lib.HostGenPassword(secret, c.byref(disk), output) == 0
    return output.raw


lib.HostReset(0)
assert secret_ref(b"Model", b"123456") == VECTOR_SECRET
assert password_ref(VECTOR_SECRET, b"Model", b"123456") == VECTOR_PASSWORD
assert secret_call(b"Model", b"123456") == VECTOR_SECRET
assert password_call(VECTOR_SECRET, b"Model", b"123456") == VECTOR_PASSWORD
cases = [
    (b"Model" + b" " * 35, b"123456" + b" " * 14),
    (b"model", b"123456"),
    (b" Model", b"123456"),
    (b"Mod el", b"12 3456"),
    (b"M" * 40, b"S" * 20),
]
for model, serial in cases:
    expected = secret_ref(model, serial)
    assert secret_call(model, serial) == expected
    assert password_call(expected, model, serial) == password_ref(expected, model, serial)
assert secret_call(b"Model   ", b"123456  ") == VECTOR_SECRET
assert password_call(VECTOR_SECRET, b"Model   ", b"123456  ") == VECTOR_PASSWORD
for secret in (bytes(32), bytes(range(32)), bytes(31) + b"\x01", bytes([255]) * 32):
    lib.HostReset(0)
    expected = password_ref(secret, b"Model", b"123456")
    assert password_call(secret, b"Model", b"123456") == expected
    assert lib.HostHmacCalls() == 0
    assert lib.HostPbkdfCalls() == 1
    inplace = c.create_string_buffer(secret, 32)
    disk = identity(b"Model", b"123456")
    assert lib.HostGenPassword(inplace, c.byref(disk), inplace) == 0
    assert inplace.raw == expected

invalid = [None, Identity(), identity(b"", b"serial"), identity(b"model", b"")]
bad_model = identity(b"Model", b"123456")
bad_model.Model = b"M" * 41
bad_serial = identity(b"Model", b"123456")
bad_serial.Serial = b"S" * 21
invalid += [bad_model, bad_serial]
for disk in invalid:
    for is_password in (False, True):
        lib.HostReset(0)
        output = c.create_string_buffer(b"X" * 32, 32)
        pointer = c.byref(disk) if disk is not None else None
        status = lib.HostGenPassword(VECTOR_SECRET, pointer, output) if is_password else \
            lib.HostGenSecret(pointer, output)
        assert status == ERROR | 2 and output.raw == bytes(32)
        assert lib.HostHmacCalls() == lib.HostPbkdfCalls() == 0
lib.HostReset(0)
output = c.create_string_buffer(b"X" * 32, 32)
disk = identity(b"Model", b"123456")
assert lib.HostGenPassword(None, c.byref(disk), output) == ERROR | 2
assert output.raw == bytes(32)
assert lib.HostHmacCalls() == lib.HostPbkdfCalls() == 0
assert lib.HostGenSecret(c.byref(disk), None) == ERROR | 2
assert lib.HostGenPassword(VECTOR_SECRET, c.byref(disk), None) == ERROR | 2
for failure in (2, 3):
    lib.HostReset(failure)
    output = c.create_string_buffer(b"X" * 32, 32)
    status = lib.HostGenPassword(VECTOR_SECRET, c.byref(disk), output) if failure == 3 else \
        lib.HostGenSecret(c.byref(disk), output)
    assert status == ERROR | 7 and output.raw == bytes(32)

lib.HostReset(0)
disk = identity(b"Model   ", b"123456  ")
before = bytes(disk)
output = (c.c_ubyte * 34)(*([0x55] * 34))
assert lib.HostGenSecret(c.byref(disk), c.byref(output, 1)) == 0
assert bytes(output)[1:33] == VECTOR_SECRET and output[0] == output[33] == 0x55
assert lib.HostGenPassword(VECTOR_SECRET, c.byref(disk), c.byref(output, 1)) == 0
assert bytes(output)[1:33] == VECTOR_PASSWORD and output[0] == output[33] == 0x55
assert bytes(disk) == before
# 派生层直接使用 Identity，不重复去除空格。
disk.Model = b"Model "
assert lib.HostGenSecret(c.byref(disk), c.byref(output, 1)) == 0
assert bytes(output)[1:33] == hmac.digest(
    hashlib.md5(b"PeroperoGames").digest(), b"Model 123456PunchOSOGNVMESECRET", "sha256")
symbols = subprocess.check_output(["nm", "-C", str(OUT / "UserPassword.o")], text=True)
strings = subprocess.check_output(["strings", "-a", str(OUT / "UserPassword.o")], text=True)
assert not any(text in symbols + strings for text in (
    "Gen_UserSecret", "Md5HashAll", "HmacSha256All", "PeroperoGames", "PunchOSOGNVMESECRET"))
assert "SealSecret-DoNotShipToUEFI" not in (OUT / "UserPassword.d").read_text()
print("PASS: supplied UserSecret/UserPassword vectors using original EDK II crypto wrappers.")
print("PASS: NVME_IDENTITY ABI, Identify field processing, case/order, binary NUL secrets and in-place output.")
print("PASS: null/field bounds checks, crypto failure output clearing and output bounds.")
print("PASS: runtime UserPassword compiled without MD5 or factory generator dependencies.")
