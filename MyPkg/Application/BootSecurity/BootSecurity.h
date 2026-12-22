/** @file
  共用的平台配置、服务表及阶段结果，不包含工厂算法接口。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef BOOT_SECURITY_H_
#define BOOT_SECURITY_H_

#include "../NVMe/NVMeSecurity.h"
#include "../TPM/TPMSecurity.h"

enum class BOOT_DISK_SECURITY : UINT8 { Unspecified, TcgSsc, Ata, Auto };

struct BOOT_SECURITY_CONFIG {
    BOOLEAN Configured;
    BOOT_DISK_SECURITY DiskSecurity;
    CONST CHAR16 *VariableName;
    EFI_GUID VariableGuid;
    UINT8 ExpectedPcrA[TPM_SHA256_DIGEST_SIZE];
    UINT8 EnterDigest[TPM_SHA256_DIGEST_SIZE];
    UINT8 CloseDigest[TPM_SHA256_DIGEST_SIZE];
};

struct BOOT_SECURITY_SERVICES {
    EFI_BOOT_SERVICES *Boot;
    EFI_RUNTIME_SERVICES *Runtime;
    EFI_TCG2_PROTOCOL *Tcg2;
};

struct BOOT_SECURITY_RESULT {
    EFI_STATUS OperationStatus;
    EFI_STATUS PhaseStatus;
    UINT32 TpmRc;
    // 须确认 PCR15=C；Secure Boot 关闭时还须确认专属变量已删除。
    BOOLEAN HandoffAllowed;
};

EFI_STATUS ValidateBootSecurityConfig(IN CONST BOOT_SECURITY_CONFIG &Config);
using BOOT_SECURITY_RUN = EFI_STATUS (*)(
    CONST BOOT_SECURITY_CONFIG &, CONST BOOT_SECURITY_SERVICES &, BOOT_SECURITY_RESULT *);

// 平台配置；Configured=FALSE 时不执行流程。
BOOT_SECURITY_CONFIG GetBootSecurityConfig();
EFI_STATUS BootSecurityEntry(BOOT_SECURITY_RUN Run, CONST BOOT_SECURITY_CONFIG &Config);

#endif
