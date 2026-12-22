/** @file
  工厂兼容算法：HMAC-SHA256(MD5(固定标签), Model||Serial||用途标签)。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "UserSecret.h"
extern "C" {
#include <Library/BaseLib.h>
#include <Library/BaseCryptLib.h>
#include <Library/BaseMemoryLib.h>
}

namespace {
// MD5("PeroperoGames") 的原始 16 字节，仅固定标签预计算，不改变派生算法。
CONST UINT8 FactoryKey[] = {
    0x57, 0x47, 0x34, 0x9b, 0x78, 0xcc, 0xd6, 0xa7,
    0x61, 0xd3, 0x46, 0xe4, 0x9b, 0x2c, 0x83, 0x8d
};
CONST CHAR8 MessageSuffix[] = "PunchOSOGNVMESECRET";
} // namespace

static_assert(sizeof(FactoryKey) == 16, "MD5 key must be 16 raw bytes");
static_assert(USER_SECRET_SIZE == SHA256_DIGEST_SIZE, "UserSecret must be 32 raw bytes");

EFI_STATUS
Gen_UserSecret(IN CONST NVME_IDENTITY *Identity, OUT UINT8 OgNvmeSecret[USER_SECRET_SIZE]) {
    if (OgNvmeSecret == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    if (Identity == NULL) {
        ZeroMem(OgNvmeSecret, USER_SECRET_SIZE);
        return EFI_INVALID_PARAMETER;
    }
    UINTN ModelLength = AsciiStrnLenS(Identity->Model, sizeof(Identity->Model));
    UINTN SerialLength = AsciiStrnLenS(Identity->Serial, sizeof(Identity->Serial));
    if (ModelLength == 0 || ModelLength >= sizeof(Identity->Model) || SerialLength == 0
        || SerialLength >= sizeof(Identity->Serial)) {
        ZeroMem(OgNvmeSecret, USER_SECRET_SIZE);
        return EFI_INVALID_PARAMETER;
    }

    UINT8 Message
        [sizeof(Identity->Model) + sizeof(Identity->Serial) - 2 + sizeof(MessageSuffix) - 1] = {};
    UINT8 Derived[USER_SECRET_SIZE] = {};
    CopyMem(Message, Identity->Model, ModelLength);
    CopyMem(Message + ModelLength, Identity->Serial, SerialLength);
    CopyMem(Message + ModelLength + SerialLength, MessageSuffix, sizeof(MessageSuffix) - 1);
    UINTN MessageLength = ModelLength + SerialLength + sizeof(MessageSuffix) - 1;
    BOOLEAN Success = HmacSha256All(
        Message, MessageLength, FactoryKey, sizeof(FactoryKey), Derived);
    if (Success) {
        CopyMem(OgNvmeSecret, Derived, sizeof(Derived));
    } else {
        ZeroMem(OgNvmeSecret, USER_SECRET_SIZE);
    }
    ZeroMem(Message, sizeof(Message));
    ZeroMem(Derived, sizeof(Derived));
    return Success ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}
