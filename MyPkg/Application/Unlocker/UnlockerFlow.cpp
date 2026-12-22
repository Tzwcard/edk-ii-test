/** @file
  启动解锁业务，仅由 Unlocker.inf 编译。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "Unlocker.h"
#include "../BootSecurity/Internal.h"
#include "../Util/DebugPrint.h"
using namespace BootSecurityInternal;

EFI_STATUS RunUnlocker(
    IN CONST BOOT_SECURITY_CONFIG &Config,
    IN CONST BOOT_SECURITY_SERVICES &Services,
    IN UNLOCK_PASSWORD_DERIVER DerivePassword,
    OUT BOOT_SECURITY_RESULT *Result) {
    EFI_STATUS Status = Prepare(Config, Services, Result);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (DerivePassword == NULL) {
        Result->OperationStatus = EFI_UNSUPPORTED;
        return EFI_UNSUPPORTED;
    }
    PhaseWindow Phase(Config, Services.Tcg2, *Result);
    Status = Phase.Enter();
    if (Status != EFI_SUCCESS) {
        LOG_E("PCR state not match\r\n");
        return Finish(Phase, Status, Result);
    }
    UINT8 Secret[TPM_SECRET_MAX] = {}, Password[32] = {};
    TPM_SEALED_BLOB Blob = {};
    UINT8 *Record = NULL;
    UINTN RecordSize = 0;
    BOOLEAN BlockHandoff = FALSE;
    UEFINvram Variable(
        Config.VariableName, Config.VariableGuid, VariableAttributes, Services.Runtime);
    Status = [&]() -> EFI_STATUS {
        NVRAMCommand Raw(Services.Runtime);
        UINTN ExistingSize = 0;
        UINT32 ExistingAttributes = 0;
        EFI_STATUS Operation = Raw.GetVariable(
            Config.VariableName, Config.VariableGuid, &ExistingAttributes, &ExistingSize, NULL);
        if (Operation != EFI_BUFFER_TOO_SMALL && Operation != EFI_SUCCESS) {
            LOG_E("Failed to get UEFI NVRAM\r\n");
            return Operation;
        }
        BOOLEAN SecureBoot = FALSE;
        Operation = CheckSecureBoot(Services.Runtime, &SecureBoot);
        if (Operation != EFI_SUCCESS) {
            return Operation;
        }
#ifndef MDEPKG_NDEBUG
        // Opt-in 测试：当前机器SB是关的，需要忽略SB状态
        SecureBoot = TRUE;
#endif
        if (!SecureBoot) {
            // Secure Boot 关闭时，专属 Name/GUID 的清除优先于属性匹配。
            // 删除或确认不存在失败时，即使 PCR 已到 C，也不允许交接。
            LOG_W("Secure boot disabled, clearing UEFI NV...\r\n");

            BlockHandoff = TRUE;
            Operation = Raw.DeleteVariable(Config.VariableName, Config.VariableGuid);
            if (Operation != EFI_SUCCESS) {
                return Operation;
            }
            UINTN RemainingSize = 0;
            Operation = Raw.GetVariable(
                Config.VariableName, Config.VariableGuid, NULL, &RemainingSize, NULL);
            if (Operation != EFI_NOT_FOUND) {
                return EFI_ERROR(Operation) && Operation != EFI_BUFFER_TOO_SMALL
                           ? Operation
                           : EFI_COMPROMISED_DATA;
            }
            BlockHandoff = FALSE;
            return EFI_SECURITY_VIOLATION;
        }
        if (ExistingAttributes != VariableAttributes) {
            LOG_E("UEFI NVRAM attribute not match, expected NV | BS, got %08x\r\n", ExistingAttributes);
            return EFI_ACCESS_DENIED;
        }
        EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *Controller;
        Operation = FindSingleDrive(Services.Boot, &Controller);
        if (Operation != EFI_SUCCESS) {
            LOG_E("Cannot find single NVMe drive\r\n");
            return Operation;
        }
        NVMeCommand Commands(Controller);
        NVMeSecurity Security(Commands);
        DriveState State = {};
        Operation = InspectDrive(Commands, Security, Config.DiskSecurity, TRUE, &State);
        if (Operation != EFI_SUCCESS) {
            LOG_E("Cannot get drive info\r\n");
            return Operation;
        }
        // 跳过已解锁设备的认证，不跳过本函数末尾的 PCR15 阶段关闭。
        if (!State.NeedUnlock && !State.NeedMbrDone) {
            LOG_I("Drive unlocked, skipping...\r\n");
            return EFI_SUCCESS;
        }
        UINT32 Attributes = 0;
        Operation = Variable.Read(&Record, &RecordSize, &Attributes);
        if (Operation != EFI_SUCCESS) {
            LOG_E("Failed to read UEFI NVRAM\r\n");
            return Operation;
        }
        if (Attributes != VariableAttributes) {
            return EFI_ACCESS_DENIED;
        }
        Operation = TPMBlob::Decode(Record, RecordSize, &Blob);
        if (Operation != EFI_SUCCESS) {
            LOG_E("Cannot decode TPMBlob\r\n");
            return Operation;
        }
        if (Blob.Sha256PcrMask != BIT15) {
            ZeroMem(&Blob, sizeof(Blob));
            return EFI_SECURITY_VIOLATION;
        }
        TPMSecurity Tpm;
        UINTN SecretSize = sizeof(Secret);
        Operation = Tpm.Unseal(
            Services.Tcg2,
            &Blob,
            TPM_SHA256_SELECTION::Single(PhasePcr),
            Secret,
            &SecretSize,
            &Result->TpmRc);
        if (Operation != EFI_SUCCESS) {
            LOG_E("Failed to unseal TPM data\r\n");
            return Operation;
        }
        if (SecretSize == 0 || SecretSize > sizeof(Secret)) {
            LOG_E("Unsealed secret data corrupted\r\n");
            return EFI_COMPROMISED_DATA;
        }

        LOG_V("Unsealed NVMe Secret: ");
        for (UINTN i = 0; i < SecretSize; i++) {
            LOG_V("%02x", Secret[i]);
        }
        LOG_V("\r\n");

        UINTN PasswordSize = sizeof(Password);
        Operation = Normalize(DerivePassword(
            Secret, SecretSize, &State.Identity, State.Protocol, Password, &PasswordSize));
        ZeroMem(Secret, sizeof(Secret));
        if (Operation != EFI_SUCCESS) {
            return Operation;
        }
        if (PasswordSize == 0 || PasswordSize > sizeof(Password)
            || (State.Protocol == BOOT_DISK_SECURITY::Ata && PasswordSize != 32)) {
            return EFI_BAD_BUFFER_SIZE;
        }

        LOG_V("Calculated NVMe password: ");
        for (UINTN i = 0; i < PasswordSize; i++) {
            LOG_V("%02x", Password[i]);
        }
        LOG_V("\r\n");

        if (State.Protocol == BOOT_DISK_SECURITY::Ata) {
            Operation = Security.UnlockAtaUser(Password, (UINT32)PasswordSize);
            // Unlock 成功并确认 Locked=FALSE 后，再显式 Freeze。
            if (Operation == EFI_SUCCESS) {
                Operation = Security.FreezeAtaSecurity();
            }
            LOG_V("[ATA] Unlock Result: %r\r\n", Operation);
            return Operation;
        }
        if (State.NeedUnlock) {
            Operation = Security.UnlockGlobalRangeUser1(Password, (UINT32)PasswordSize);
            LOG_V("[TCG] GlobalRangeUnlock Result: %r\r\n", Operation);
        }
        if (Operation == EFI_SUCCESS && State.NeedMbrDone) {
            Operation = Security.SetMbrDoneUser1(Password, (UINT32)PasswordSize);
            LOG_V("[TCG] SetMbrDone Result: %r\r\n", Operation);
        }
        return Operation;
    }();
    ZeroMem(Secret, sizeof(Secret));
    ZeroMem(Password, sizeof(Password));
    ZeroMem(&Blob, sizeof(Blob));
    ReleaseRecord(Record, RecordSize);
    Status = Finish(Phase, Status, Result);
    if (BlockHandoff) {
        Result->HandoffAllowed = FALSE;
    }
    return Status;
}
