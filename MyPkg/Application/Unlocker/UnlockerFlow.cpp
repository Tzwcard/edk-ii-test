/** @file
  启动解锁业务，仅由 Unlocker.inf 编译。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "Unlocker.h"
#include "../BootSecurity/Internal.h"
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
            return Operation;
        }
        BOOLEAN SecureBoot = FALSE;
        Operation = CheckSecureBoot(Services.Runtime, &SecureBoot);
        if (Operation != EFI_SUCCESS) {
            return Operation;
        }
        if (!SecureBoot) {
            // Secure Boot 关闭时，专属 Name/GUID 的清除优先于属性匹配。
            // 删除或确认不存在失败时，即使 PCR 已到 C，也不允许交接。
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
            return EFI_ACCESS_DENIED;
        }
        EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *Controller;
        Operation = FindSingleDrive(Services.Boot, &Controller);
        if (Operation != EFI_SUCCESS) {
            return Operation;
        }
        NVMeCommand Commands(Controller);
        NVMeSecurity Security(Commands);
        DriveState State = {};
        Operation = InspectDrive(Commands, Security, Config.DiskSecurity, TRUE, &State);
        if (Operation != EFI_SUCCESS) {
            return Operation;
        }
        // 跳过已解锁设备的认证，不跳过本函数末尾的 PCR15 阶段关闭。
        if (!State.NeedUnlock && !State.NeedMbrDone) {
            return EFI_SUCCESS;
        }
        UINT32 Attributes = 0;
        Operation = Variable.Read(&Record, &RecordSize, &Attributes);
        if (Operation != EFI_SUCCESS) {
            return Operation;
        }
        if (Attributes != VariableAttributes) {
            return EFI_ACCESS_DENIED;
        }
        Operation = TPMBlob::Decode(Record, RecordSize, &Blob);
        if (Operation != EFI_SUCCESS) {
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
            return Operation;
        }
        if (SecretSize == 0 || SecretSize > sizeof(Secret)) {
            return EFI_COMPROMISED_DATA;
        }
        UINTN PasswordSize = sizeof(Password);
        Operation = Normalize(DerivePassword(
            Secret, SecretSize, &State.Identity, Config.DiskSecurity, Password, &PasswordSize));
        ZeroMem(Secret, sizeof(Secret));
        if (Operation != EFI_SUCCESS) {
            return Operation;
        }
        if (PasswordSize == 0 || PasswordSize > sizeof(Password)
            || (Config.DiskSecurity == BOOT_DISK_SECURITY::Ata && PasswordSize != 32)) {
            return EFI_BAD_BUFFER_SIZE;
        }
        if (Config.DiskSecurity == BOOT_DISK_SECURITY::Ata) {
            Operation = Security.UnlockAtaUser(Password, (UINT32)PasswordSize);
            // Unlock 成功并确认 Locked=FALSE 后，再显式 Freeze。
            if (Operation == EFI_SUCCESS) {
                Operation = Security.FreezeAtaSecurity();
            }
            return Operation;
        }
        if (State.NeedUnlock) {
            Operation = Security.UnlockGlobalRangeUser1(Password, (UINT32)PasswordSize);
        }
        if (Operation == EFI_SUCCESS && State.NeedMbrDone) {
            Operation = Security.SetMbrDoneUser1(Password, (UINT32)PasswordSize);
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
