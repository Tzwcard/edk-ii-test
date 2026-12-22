/** @file
  BootManager 前的主控解锁入口。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "Unlocker.h"
#include "../DataProcess/UserPassword.h"
extern "C" {
#include <Library/BaseMemoryLib.h>
}

namespace {
EFI_STATUS DerivePassword(
    CONST UINT8 *Secret, UINTN SecretSize, CONST NVME_IDENTITY *Identity,
    BOOT_DISK_SECURITY Security, UINT8 *Password, UINTN *Size) {
    if (Size == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    UINTN Capacity = *Size;
    *Size = 0;
    if (Password == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    ZeroMem(Password, Capacity);
    if (SecretSize != USER_SECRET_SIZE ||
        (Security != BOOT_DISK_SECURITY::TcgSsc && Security != BOOT_DISK_SECURITY::Ata)) {
        return EFI_INVALID_PARAMETER;
    }
    if (Capacity < USER_PASSWORD_SIZE) {
        return EFI_BUFFER_TOO_SMALL;
    }
    EFI_STATUS Status = Gen_UserPassword(Secret, Identity, Password);
    if (!EFI_ERROR(Status)) {
        *Size = USER_PASSWORD_SIZE;
    }
    return Status;
}

EFI_STATUS RunBootUnlock(
    CONST BOOT_SECURITY_CONFIG &Config,
    CONST BOOT_SECURITY_SERVICES &Services,
    BOOT_SECURITY_RESULT *Result) {
    return RunUnlocker(Config, Services, DerivePassword, Result);
}
} // namespace

extern "C" EFI_STATUS EFIAPI UefiMain(EFI_HANDLE, EFI_SYSTEM_TABLE *) {
    BOOT_SECURITY_CONFIG Config = GetBootSecurityConfig();
    return BootSecurityEntry(RunBootUnlock, Config);
}
