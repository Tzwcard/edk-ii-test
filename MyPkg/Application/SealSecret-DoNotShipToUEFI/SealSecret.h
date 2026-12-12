/** @file
**/
#ifndef SEAL_SECRET_H_
#define SEAL_SECRET_H_

#include "../BootSecurity/BootSecurity.h"

// 仅工厂程序使用；Size 输入容量、输出实际长度。
using SEAL_SECRET_GENERATOR =
    EFI_STATUS (*)(CONST NVME_IDENTITY *Identity, UINT8 *Secret, UINTN *Size);

EFI_STATUS RunSealSecret(
    CONST BOOT_SECURITY_CONFIG &Config,
    CONST BOOT_SECURITY_SERVICES &Services,
    SEAL_SECRET_GENERATOR GenSecretUser,
    BOOT_SECURITY_RESULT *Result);

#endif // SEAL_SECRET_H_
