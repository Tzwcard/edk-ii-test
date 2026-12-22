/** @file
  工厂封存业务，仅由 SealSecret.inf 编译。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "SealSecret.h"
#include "../BootSecurity/Internal.h"
#include "../Util/DebugPrint.h"
using namespace BootSecurityInternal;

namespace {
EFI_STATUS ConfirmClosedPcr(
    CONST BOOT_SECURITY_SERVICES &Services,
    CONST UINT8 ExpectedC[DigestSize],
    BOOT_SECURITY_RESULT *Result) {
    TPMCommand Command;
    UINT8 Current[DigestSize] = {};
    EFI_STATUS Status = Command.ReadPcr(Services.Tcg2, PhasePcr, Current, &Result->TpmRc);
    if (Status == EFI_SUCCESS && CompareMem(Current, ExpectedC, DigestSize) != 0) {
        Status = EFI_SECURITY_VIOLATION;
    }
    Result->PhaseStatus = Status;
    Result->HandoffAllowed = Status == EFI_SUCCESS;
    return Status;
}
} // namespace

EFI_STATUS RunSealSecret(
    IN CONST BOOT_SECURITY_CONFIG &Config,
    IN CONST BOOT_SECURITY_SERVICES &Services,
    IN SEAL_SECRET_GENERATOR GenSecretUser,
    OUT BOOT_SECURITY_RESULT *Result) {
    EFI_STATUS Status = Prepare(Config, Services, Result);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (GenSecretUser == NULL) {
        Result->OperationStatus = EFI_UNSUPPORTED;
        return EFI_UNSUPPORTED;
    }
    UINT8 ExpectedB[DigestSize] = {}, ExpectedC[DigestSize] = {};
    UINT8 ExpectedPcrDigest[DigestSize] = {};
    Status = ComputePhasePcrs(Config, ExpectedB, ExpectedC);
    if (Status == EFI_SUCCESS && !Sha256HashAll(ExpectedB, sizeof(ExpectedB), ExpectedPcrDigest)) {
        LOG_E("Failed to validate PCR states\r\n");
        Status = EFI_DEVICE_ERROR;
    }
    if (Status == EFI_SUCCESS) {
        // USB 工厂工具在 Unlocker 已建立的 C 上运行，仅检查状态，不改变 PCR。
        Status = ConfirmClosedPcr(Services, ExpectedC, Result);
    }
    if (Status != EFI_SUCCESS) {
        LOG_E("Failed to confirm PCR state C\r\n");
        Result->OperationStatus = Status;
        return Status;
    }
    UINT8 Secret[TPM_SECRET_MAX] = {};
    UINT8 Record[TPM_SEALED_RECORD_MAX] = {};
    TPM_SEALED_BLOB Blob = {};
    UINT8 *ReadBack = NULL;
    UINTN ReadBackSize = 0;
    UEFINvram Variable(
        Config.VariableName, Config.VariableGuid, VariableAttributes, Services.Runtime);
    Status = [&]() -> EFI_STATUS {
        EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *Controller;
        EFI_STATUS Operation = FindSingleDrive(Services.Boot, &Controller);
        if (Operation != EFI_SUCCESS) {
            LOG_E("Cannot find single NVMe drive\r\n");
            return Operation;
        }
        NVMeCommand Commands(Controller);
        NVMeSecurity Security(Commands);
        DriveState State = {};
        Operation = InspectDrive(Commands, Security, Config.DiskSecurity, FALSE, &State);
        if (Operation != EFI_SUCCESS) {
            LOG_E("Cannot get drive info\r\n");
            return Operation;
        }
        UINTN SecretSize = sizeof(Secret);
        Operation = Normalize(GenSecretUser(&State.Identity, Secret, &SecretSize));
        if (Operation != EFI_SUCCESS) {
            LOG_E("Failed to generate og_nvme_secret\r\n");
            return Operation;
        }
        if (SecretSize == 0 || SecretSize > sizeof(Secret)) {
            return EFI_BAD_BUFFER_SIZE;
        }

        // Print calculated secret
        LOG_V("NVMe Secret: ");
        for (UINTN i = 0; i < SecretSize; i++) {
            LOG_V("%02x", Secret[i]);
        }
        LOG_V("\r\n");

        TPMSecurity Tpm;
        Operation = Tpm.SealForPcrDigest(
            Services.Tcg2,
            Secret,
            SecretSize,
            TPM_SHA256_SELECTION::Single(PhasePcr),
            ExpectedPcrDigest,
            &Blob,
            &Result->TpmRc);
        ZeroMem(Secret, sizeof(Secret));
        if (Operation != EFI_SUCCESS) {
            LOG_E("Failed to seal digest into TPM with PCR state\r\n");
            return Operation;
        }
        // 实际 PCR15=C，此处不尝试目标 B 的 Unseal；下次正常启动在 B 验证。
        UINTN RecordSize = sizeof(Record);
        Operation = TPMBlob::Encode(&Blob, Record, &RecordSize);
        if (Operation != EFI_SUCCESS) {
            LOG_E("Failed to encode TPM blob\r\n");
            return Operation;
        }
        // 工厂明确替换该变量；其他失败不解释为不存在。
        Operation = Variable.Delete();
        if (Operation != EFI_SUCCESS && Operation != EFI_NOT_FOUND) {
            return Operation;
        }
        Operation = Variable.Write(Record, RecordSize);
        if (Operation != EFI_SUCCESS) {
            LOG_E("Failed to write UEFI NV\r\n");
            return Operation;
        }
        UINT32 Attributes = 0;
        Operation = Variable.Read(&ReadBack, &ReadBackSize, &Attributes);
        if (Operation == EFI_SUCCESS
            && (Attributes != VariableAttributes || ReadBackSize != RecordSize
                || CompareMem(ReadBack, Record, RecordSize) != 0)) {
            Operation = EFI_COMPROMISED_DATA;
        }
        return Operation;
    }();
    ZeroMem(Secret, sizeof(Secret));
    ZeroMem(&Blob, sizeof(Blob));
    ZeroMem(Record, sizeof(Record));
    ReleaseRecord(ReadBack, ReadBackSize);
    Result->OperationStatus = Normalize(Status);
    UINT32 OperationRc = Result->TpmRc;
    EFI_STATUS PhaseStatus = ConfirmClosedPcr(Services, ExpectedC, Result);
    if (PhaseStatus != EFI_SUCCESS) {
        LOG_E("PCR C not match\r\n");
        return PhaseStatus;
    }
    Result->TpmRc = OperationRc;
    return Result->OperationStatus;
}
