/** @file
  BootManager 前的主控解锁入口。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "Unlocker.h"
extern "C" {
#include <Library/BaseMemoryLib.h>
}

namespace {
EFI_STATUS DerivePassword(
    CONST UINT8 *, UINTN, CONST NVME_IDENTITY *, BOOT_DISK_SECURITY, UINT8 *Password, UINTN *Size) {
    ZeroMem(Password, *Size);
    *Size = 0;
    // TODO：实现 KDF(og_nvme_secret, 当前 Serial, salt, ...)，须与制盘端一致。
    // 明确定义 salt、域分离、参数、编码以及 SSC/ATA 输出长度。
    return EFI_UNSUPPORTED;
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
