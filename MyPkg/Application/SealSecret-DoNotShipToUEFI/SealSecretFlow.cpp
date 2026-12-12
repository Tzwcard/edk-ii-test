/** @file
  工厂封存业务，仅由 SealSecret.inf 编译。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "SealSecret.h"
#include "../BootSecurity/Internal.h"
using namespace BootSecurityInternal;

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
    PhaseWindow Phase(Config, Services.Tcg2, *Result);
    Status = Phase.Enter();
    if (Status != EFI_SUCCESS) {
        return Finish(Phase, Status, Result);
    }
    UINT8 Secret[TPM_SECRET_MAX] = {}, Verified[TPM_SECRET_MAX] = {};
    UINT8 SecretDigest[DigestSize] = {}, VerifiedDigest[DigestSize] = {};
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
            return Operation;
        }
        NVMeCommand Commands(Controller);
        NVMeSecurity Security(Commands);
        DriveState State = {};
        Operation = InspectDrive(Commands, Security, Config.DiskSecurity, FALSE, &State);
        if (Operation != EFI_SUCCESS) {
            return Operation;
        }
        UINTN SecretSize = sizeof(Secret);
        Operation = Normalize(GenSecretUser(&State.Identity, Secret, &SecretSize));
        if (Operation != EFI_SUCCESS) {
            return Operation;
        }
        if (SecretSize == 0 || SecretSize > sizeof(Secret)) {
            return EFI_BAD_BUFFER_SIZE;
        }
        if (!Sha256HashAll(Secret, SecretSize, SecretDigest)) {
            return EFI_DEVICE_ERROR;
        }
        TPMSecurity Tpm;
        Operation = Tpm.Seal(
            Services.Tcg2,
            Secret,
            SecretSize,
            TPM_SHA256_SELECTION::Single(PhasePcr),
            &Blob,
            &Result->TpmRc);
        ZeroMem(Secret, sizeof(Secret));
        if (Operation != EFI_SUCCESS) {
            return Operation;
        }
        UINTN VerifiedSize = sizeof(Verified);
        Operation = Tpm.Unseal(
            Services.Tcg2,
            &Blob,
            TPM_SHA256_SELECTION::Single(PhasePcr),
            Verified,
            &VerifiedSize,
            &Result->TpmRc);
        if (Operation == EFI_SUCCESS) {
            if (VerifiedSize != SecretSize || !Sha256HashAll(Verified, VerifiedSize, VerifiedDigest)
                || CompareMem(SecretDigest, VerifiedDigest, DigestSize) != 0) {
                Operation = EFI_SECURITY_VIOLATION;
            }
        }
        ZeroMem(Verified, sizeof(Verified));
        if (Operation != EFI_SUCCESS) {
            return Operation;
        }
        UINTN RecordSize = sizeof(Record);
        Operation = TPMBlob::Encode(&Blob, Record, &RecordSize);
        if (Operation != EFI_SUCCESS) {
            return Operation;
        }
        // 工厂明确替换该变量；其他失败不解释为不存在。
        Operation = Variable.Delete();
        if (Operation != EFI_SUCCESS && Operation != EFI_NOT_FOUND) {
            return Operation;
        }
        Operation = Variable.Write(Record, RecordSize);
        if (Operation != EFI_SUCCESS) {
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
    ZeroMem(Verified, sizeof(Verified));
    ZeroMem(SecretDigest, sizeof(SecretDigest));
    ZeroMem(VerifiedDigest, sizeof(VerifiedDigest));
    ZeroMem(&Blob, sizeof(Blob));
    ZeroMem(Record, sizeof(Record));
    ReleaseRecord(ReadBack, ReadBackSize);
    return Finish(Phase, Status, Result);
}
