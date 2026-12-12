/** @file
  工厂秘密封存入口，仅在明确配置后运行。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "SealSecret.h"
extern "C" {
#include <Library/BaseMemoryLib.h>
}

namespace {
EFI_STATUS GenSecretUser(CONST NVME_IDENTITY *, UINT8 *Secret, UINTN *Size) {
    ZeroMem(Secret, *Size);
    *Size = 0;
    // TODO：实现 GenSecret_User(Model, Serial, K_factory, ...)，须与工厂制盘端一致。
    // 不以随机数、硬编码密钥或 Model/Serial 的简单拼接代替。
    // K_factory 及其生成逻辑仅属于工厂程序，不得加入 Unlocker。
    return EFI_UNSUPPORTED;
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
