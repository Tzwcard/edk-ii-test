// 仅主机测试：拦截参数和故障，正常计算调用原始 BaseCryptLib 包装实现。
#include "../../MyPkg/Application/SealSecret-DoNotShipToUEFI/UserSecret.h"
#include "../../MyPkg/Application/DataProcess/UserPassword.h"
#include "../../MyPkg/Application/Util/ValueAccess.h"
extern "C" {
#include <Library/BaseLib.h>
#include <Library/BaseCryptLib.h>
#include <Library/BaseMemoryLib.h>
BOOLEAN EFIAPI RealHmacSha256All(CONST VOID *, UINTN, CONST UINT8 *, UINTN, UINT8 *);
BOOLEAN EFIAPI RealPkcs5HashPassword(
    UINTN, CONST CHAR8 *, UINTN, CONST UINT8 *, UINTN, UINTN, UINTN, UINT8 *);
}
#include <cassert>
#include <cstring>

static unsigned Failure, HmacCalls, PbkdfCalls;
VOID *EFIAPI ZeroMem(VOID *Data, UINTN Size) { return memset(Data, 0, Size); }
VOID *EFIAPI CopyMem(VOID *To, CONST VOID *From, UINTN Size) { return memmove(To, From, Size); }
UINTN EFIAPI AsciiStrnLenS(CONST CHAR8 *String, UINTN Maximum) {
    UINTN Length = 0;
    if (String != NULL) {
        while (Length < Maximum && String[Length] != 0) { Length++; }
    }
    return Length;
}

BOOLEAN EFIAPI HmacSha256All(
    CONST VOID *Data, UINTN Size, CONST UINT8 *Key, UINTN KeySize, UINT8 *Hash) {
    HmacCalls++;
    assert(KeySize == 16 && Size <= 40 + 20 + sizeof("PunchOSOGNVMESECRET") - 1);
    if (Failure == 2) { memset(Hash, 0xA5, 32); return FALSE; }
    return RealHmacSha256All(Data, Size, Key, KeySize, Hash);
}
BOOLEAN EFIAPI Pkcs5HashPassword(
    UINTN PasswordLength, CONST CHAR8 *Password, UINTN SaltLength, CONST UINT8 *Salt,
    UINTN IterationCount, UINTN DigestSize, UINTN KeyLength, UINT8 *OutKey) {
    PbkdfCalls++;
    assert(PasswordLength == 32 && SaltLength > 0 && SaltLength <= 60);
    assert(IterationCount == 1048576 && DigestSize == SHA256_DIGEST_SIZE && KeyLength == 32);
    if (Failure == 3) { memset(OutKey, 0xA5, 32); return FALSE; }
    return RealPkcs5HashPassword(
        PasswordLength, Password, SaltLength, Salt, IterationCount, DigestSize, KeyLength, OutKey);
}
extern "C" UINT64 HostGenSecret(CONST NVME_IDENTITY *Identity, UINT8 *Secret) {
    return Gen_UserSecret(Identity, Secret);
}
extern "C" UINT64 HostGenPassword(
    CONST UINT8 *Secret, CONST NVME_IDENTITY *Identity, UINT8 *Password) {
    return Gen_UserPassword(Secret, Identity, Password);
}
extern "C" void HostIdentityFromFields(
    CONST UINT8 Model[40], CONST UINT8 Serial[20], NVME_IDENTITY *Identity) {
    *Identity = {};
    // 使用与 NVMeCommand::ReadIdentity 相同的字段处理函数。
    GetText(Identity->Model, Model, 40);
    GetText(Identity->Serial, Serial, 20);
    Identity->SecuritySendReceiveSupported = TRUE;
}
extern "C" UINTN HostIdentitySize() { return sizeof(NVME_IDENTITY); }
extern "C" void HostReset(unsigned Fail) {
    Failure = Fail; HmacCalls = PbkdfCalls = 0;
}
extern "C" unsigned HostHmacCalls() { return HmacCalls; }
extern "C" unsigned HostPbkdfCalls() { return PbkdfCalls; }
