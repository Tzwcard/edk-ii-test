/** @file
  UEFI 入口共用装配；阶段关闭失败时停止交接。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "BootSecurity.h"
#include "../Util/DebugPrint.h"
extern "C" {
#include <Library/BaseLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
}

EFI_STATUS BootSecurityEntry(BOOT_SECURITY_RUN Run, CONST BOOT_SECURITY_CONFIG &Config) {
    EFI_STATUS Status = ValidateBootSecurityConfig(Config);
    if (Status != EFI_SUCCESS) {
        // 默认构建不可运行，不查找协议、不修改 PCR、变量或硬盘。
        return Status;
    }
    if (Run == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    BOOT_SECURITY_SERVICES Services = {gBS, gRT, NULL};
    if (gBS == NULL || gBS->LocateProtocol == NULL) {
        CpuDeadLoop();
        return EFI_UNSUPPORTED;
    }
    Status = gBS->LocateProtocol(&gEfiTcg2ProtocolGuid, NULL, (VOID **)&Services.Tcg2);
    if (Status != EFI_SUCCESS || Services.Tcg2 == NULL) {
        LOG_E("BootSecurity: TCG2 unavailable; handoff blocked.\r\n");
        CpuDeadLoop();
        return EFI_UNSUPPORTED;
    }
    BOOT_SECURITY_RESULT Result = {};
    Status = Run(Config, Services, &Result);
    if (!Result.HandoffAllowed) {
        LOG_E(
            "BootSecurity: operation=%r, phase=%r; handoff blocked.\r\n",
            Result.OperationStatus,
            Result.PhaseStatus);
        CpuDeadLoop();
        return EFI_SECURITY_VIOLATION;
    }
    LOG_I("BootSecurity: operation=%r; PCR15 phase closed.\r\n", Result.OperationStatus);
    return Status;
}
