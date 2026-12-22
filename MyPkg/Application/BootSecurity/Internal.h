/** @file
  两个应用共用的设备检查、记录及 PCR 阶段工具，不包含密钥生成算法或业务入口。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef BOOT_SECURITY_INTERNAL_H_
#define BOOT_SECURITY_INTERNAL_H_
#include "BootSecurity.h"
#include "../NVRAM/UEFINvram.h"
extern "C" {
#include <Library/BaseCryptLib.h>
#include <Library/BaseMemoryLib.h>
}

namespace BootSecurityInternal {
constexpr UINT32 PhasePcr = 15;
constexpr UINTN DigestSize = TPM_SHA256_DIGEST_SIZE;
constexpr UINT32 VariableAttributes = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS;

class PhaseWindow {
  public:
    PhaseWindow(
        CONST BOOT_SECURITY_CONFIG &Config, EFI_TCG2_PROTOCOL *Tcg2, BOOT_SECURITY_RESULT &Result);
    EFI_STATUS Enter();
    EFI_STATUS Close();

  private:
    CONST BOOT_SECURITY_CONFIG &_config;
    EFI_TCG2_PROTOCOL *_tcg2;
    BOOT_SECURITY_RESULT &_result;
    TPMCommand _command;
    BOOLEAN _extended;
    UINT8 _expectedC[DigestSize];
};

struct DriveState {
    NVME_IDENTITY Identity;
    BOOT_DISK_SECURITY Protocol;
    BOOLEAN NeedUnlock;
    BOOLEAN NeedMbrDone;
};

EFI_STATUS Normalize(EFI_STATUS Status);
EFI_STATUS ComputePhasePcrs(
    CONST BOOT_SECURITY_CONFIG &Config, UINT8 ExpectedB[DigestSize], UINT8 ExpectedC[DigestSize]);
VOID ReleaseRecord(UINT8 *Record, UINTN Size);
EFI_STATUS
FindSingleDrive(EFI_BOOT_SERVICES *Boot, EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL **Controller);
EFI_STATUS InspectDrive(
    NVMeCommand &Commands,
    NVMeSecurity &Security,
    BOOT_DISK_SECURITY Protocol,
    BOOLEAN ForUnlock,
    DriveState *State);
EFI_STATUS CheckSecureBoot(EFI_RUNTIME_SERVICES *Runtime, BOOLEAN *Enabled);
EFI_STATUS Finish(PhaseWindow &Phase, EFI_STATUS Status, BOOT_SECURITY_RESULT *Result);
EFI_STATUS Prepare(
    CONST BOOT_SECURITY_CONFIG &Config,
    CONST BOOT_SECURITY_SERVICES &Services,
    BOOT_SECURITY_RESULT *Result);
} // namespace BootSecurityInternal
#endif
