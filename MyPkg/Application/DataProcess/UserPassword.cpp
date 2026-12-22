/** @file
  PBKDF2-HMAC-SHA256：Password=32字节 UserSecret，Salt=Serial||Model。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "UserPassword.h"
extern "C" {
#include <Library/BaseLib.h>
#include <Library/BaseCryptLib.h>
#include <Library/BaseMemoryLib.h>
}

static_assert(USER_SECRET_SIZE == SHA256_DIGEST_SIZE, "UserSecret must be 32 bytes");
static_assert(USER_PASSWORD_SIZE == SHA256_DIGEST_SIZE, "UserPassword must be 32 bytes");

EFI_STATUS Gen_UserPassword(
    IN CONST UINT8 *OgNvmeSecret,
    IN CONST NVME_IDENTITY *Identity,
    OUT UINT8 UserPassword[USER_PASSWORD_SIZE]) {
    if (UserPassword == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    if (OgNvmeSecret == NULL || Identity == NULL) {
        ZeroMem(UserPassword, USER_PASSWORD_SIZE);
        return EFI_INVALID_PARAMETER;
    }
    UINTN ModelLength = AsciiStrnLenS(Identity->Model, sizeof(Identity->Model));
    UINTN SerialLength = AsciiStrnLenS(Identity->Serial, sizeof(Identity->Serial));
    if (ModelLength == 0 || ModelLength >= sizeof(Identity->Model) || SerialLength == 0
        || SerialLength >= sizeof(Identity->Serial)) {
        ZeroMem(UserPassword, USER_PASSWORD_SIZE);
        return EFI_INVALID_PARAMETER;
    }

    UINT8 Secret[USER_SECRET_SIZE] = {};
    UINT8 Salt[sizeof(Identity->Serial) + sizeof(Identity->Model) - 2] = {};
    UINT8 Derived[USER_PASSWORD_SIZE] = {};
    CopyMem(Secret, OgNvmeSecret, sizeof(Secret));
    CopyMem(Salt, Identity->Serial, SerialLength);
    CopyMem(Salt + SerialLength, Identity->Model, ModelLength);

    // BaseCryptLib 的参数类型为 CHAR8*；长度固定为 32，保留内嵌 NUL。
    BOOLEAN Success = Pkcs5HashPassword(
        sizeof(Secret),
        (CONST CHAR8 *)Secret,
        SerialLength + ModelLength,
        Salt,
        USER_PASSWORD_ITERATIONS,
        SHA256_DIGEST_SIZE,
        sizeof(Derived),
        Derived);
    if (Success) {
        CopyMem(UserPassword, Derived, sizeof(Derived));
    } else {
        ZeroMem(UserPassword, USER_PASSWORD_SIZE);
    }
    ZeroMem(Secret, sizeof(Secret));
    ZeroMem(Salt, sizeof(Salt));
    ZeroMem(Derived, sizeof(Derived));
    return Success ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}
