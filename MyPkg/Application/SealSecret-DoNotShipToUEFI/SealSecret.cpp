/** @file
  工厂秘密封存入口，仅在明确配置后运行。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "SealSecret.h"
#include "UserSecret.h"
extern "C" {
#include <Library/BaseMemoryLib.h>
}

namespace {
EFI_STATUS GenSecretUser(CONST NVME_IDENTITY *Identity, UINT8 *Secret, UINTN *Size) {
    if (Size == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    UINTN Capacity = *Size;
    *Size = 0;
    if (Secret == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    ZeroMem(Secret, Capacity);
    if (Capacity < USER_SECRET_SIZE) {
        return EFI_BUFFER_TOO_SMALL;
    }
    EFI_STATUS Status = Gen_UserSecret(Identity, Secret);
    if (!EFI_ERROR(Status)) {
        *Size = USER_SECRET_SIZE;
    }
    return Status;
}

EFI_STATUS RunFactory(
    CONST BOOT_SECURITY_CONFIG &Config,
    CONST BOOT_SECURITY_SERVICES &Services,
    BOOT_SECURITY_RESULT *Result) {
    return RunSealSecret(Config, Services, GenSecretUser, Result);
}
} // namespace

extern "C" EFI_STATUS EFIAPI UefiMain(EFI_HANDLE, EFI_SYSTEM_TABLE *) {
    BOOT_SECURITY_CONFIG Config = GetBootSecurityConfig();
    return BootSecurityEntry(RunFactory, Config);
}
