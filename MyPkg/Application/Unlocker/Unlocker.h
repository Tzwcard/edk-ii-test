/** @file
  主控解锁应用入口所需的流程接口。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef UNLOCKER_H_
#define UNLOCKER_H_

#include "../BootSecurity/BootSecurity.h"

using UNLOCK_PASSWORD_DERIVER = EFI_STATUS (*)(
    CONST UINT8 *Secret,
    UINTN SecretSize,
    CONST NVME_IDENTITY *Identity,
    BOOT_DISK_SECURITY Protocol,
    UINT8 *Password,
    UINTN *Size);

EFI_STATUS RunUnlocker(
    CONST BOOT_SECURITY_CONFIG &Config,
    CONST BOOT_SECURITY_SERVICES &Services,
    UNLOCK_PASSWORD_DERIVER DerivePassword,
    BOOT_SECURITY_RESULT *Result);

#endif
