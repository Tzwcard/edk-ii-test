/** @file
  通用设备检查、记录校验和 PCR 阶段工具；不包含工厂业务或密钥生成算法。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "Internal.h"
#include "../Util/ValueAccess.h"
extern "C" {
#include <Guid/GlobalVariable.h>
#include <Library/MemoryAllocationLib.h>
}

namespace BootSecurityInternal {
EFI_STATUS Normalize(EFI_STATUS Status) {
    return Status == EFI_SUCCESS || EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
}

VOID ReleaseRecord(UINT8 *Record, UINTN Size) {
    if (Record != NULL) {
        ZeroMem(Record, Size);
        FreePool(Record);
    }
}

PhaseWindow::PhaseWindow(
    CONST BOOT_SECURITY_CONFIG &Config, EFI_TCG2_PROTOCOL *Tcg2, BOOT_SECURITY_RESULT &Result)
    : _config(Config), _tcg2(Tcg2), _result(Result), _extended(FALSE), _expectedC{} {
}

EFI_STATUS PhaseWindow::Enter() {
    UINT8 Composite[DigestSize * 2] = {};
    UINT8 ExpectedB[DigestSize] = {};
    UINT8 Current[DigestSize] = {};
    CopyMem(Composite, _config.ExpectedPcrA, DigestSize);
    CopyMem(Composite + DigestSize, _config.EnterDigest, DigestSize);
    if (!Sha256HashAll(Composite, sizeof(Composite), ExpectedB)) {
        return EFI_DEVICE_ERROR;
    }
    CopyMem(Composite, ExpectedB, DigestSize);
    CopyMem(Composite + DigestSize, _config.CloseDigest, DigestSize);
    if (!Sha256HashAll(Composite, sizeof(Composite), _expectedC)) {
        return EFI_DEVICE_ERROR;
    }
    EFI_STATUS Status = _command.ReadPcr(_tcg2, PhasePcr, Current, &_result.TpmRc);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (CompareMem(Current, _config.ExpectedPcrA, DigestSize) != 0) {
        return EFI_SECURITY_VIOLATION;
    }
    Status = _command.ExtendPcr(_tcg2, PhasePcr, _config.EnterDigest, &_result.TpmRc);
    if (Status != EFI_SUCCESS) {
        // 结果不确定时不能假定处于 A 或 B，也不能盲目补发 Extend。
        return Status;
    }
    _extended = TRUE;
    Status = _command.ReadPcr(_tcg2, PhasePcr, Current, &_result.TpmRc);
    if (Status == EFI_SUCCESS && CompareMem(Current, ExpectedB, DigestSize) != 0) {
        Status = EFI_SECURITY_VIOLATION;
    }
    return Status;
}

EFI_STATUS PhaseWindow::Close() {
    if (!_extended) {
        return EFI_NOT_READY;
    }
    _extended = FALSE;
    EFI_STATUS Status = _command.ExtendPcr(_tcg2, PhasePcr, _config.CloseDigest, &_result.TpmRc);
    UINT8 Current[DigestSize] = {};
    if (Status == EFI_SUCCESS) {
        Status = _command.ReadPcr(_tcg2, PhasePcr, Current, &_result.TpmRc);
    }
    if (Status == EFI_SUCCESS && CompareMem(Current, _expectedC, DigestSize) != 0) {
        Status = EFI_SECURITY_VIOLATION;
    }
    _result.HandoffAllowed = Status == EFI_SUCCESS;
    return Status;
}

EFI_STATUS
FindSingleDrive(EFI_BOOT_SERVICES *Boot, EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL **Controller) {
    *Controller = NULL;
    if (Boot == NULL || Boot->LocateHandleBuffer == NULL || Boot->HandleProtocol == NULL) {
        return EFI_UNSUPPORTED;
    }
    EFI_HANDLE *Handles = NULL;
    UINTN Count = 0;
    EFI_STATUS Status = Normalize(Boot->LocateHandleBuffer(
        ByProtocol, &gEfiNvmExpressPassThruProtocolGuid, NULL, &Count, &Handles));
    if (Status == EFI_SUCCESS) {
        if (Count != 1 || Handles == NULL) {
            Status = Count == 0 ? EFI_NOT_FOUND : EFI_UNSUPPORTED;
        } else {
            Status = Normalize(Boot->HandleProtocol(
                Handles[0], &gEfiNvmExpressPassThruProtocolGuid, (VOID **)Controller));
        }
    }
    if (Handles != NULL) {
        FreePool(Handles);
    }
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (*Controller == NULL || (*Controller)->GetNextNamespace == NULL) {
        return EFI_UNSUPPORTED;
    }
    // 一个控制器可能暴露多个 namespace；要求恰好一个可枚举 namespace。
    UINT32 Namespace = MAX_UINT32;
    Status = Normalize((*Controller)->GetNextNamespace(*Controller, &Namespace));
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (Namespace == 0 || Namespace == MAX_UINT32) {
        return EFI_COMPROMISED_DATA;
    }
    Status = Normalize((*Controller)->GetNextNamespace(*Controller, &Namespace));
    return Status == EFI_NOT_FOUND ? EFI_SUCCESS
                                   : (Status == EFI_SUCCESS ? EFI_UNSUPPORTED : Status);
}

EFI_STATUS InspectDrive(
    NVMeCommand &Commands,
    NVMeSecurity &Security,
    BOOT_DISK_SECURITY Protocol,
    BOOLEAN ForUnlock,
    DriveState *State) {
    ZeroMem(State, sizeof(*State));
    EFI_STATUS Status = Commands.ReadIdentity(&State->Identity);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (!State->Identity.SecuritySendReceiveSupported) {
        return EFI_UNSUPPORTED;
    }
    if (State->Identity.Model[0] == '\0' || State->Identity.Serial[0] == '\0') {
        return EFI_COMPROMISED_DATA;
    }
    if (Protocol == BOOT_DISK_SECURITY::TcgSsc) {
        NVME_TCG_DISCOVERY Discovery = {};
        Status = Security.ReadDiscovery(&Discovery);
        if (Status != EFI_SUCCESS) {
            return Status;
        }
        if (!Discovery.LockingFeature.LockingSupported) {
            return EFI_UNSUPPORTED;
        }
        if (ForUnlock && !Discovery.LockingFeature.LockingEnabled) {
            return EFI_NOT_READY;
        }
        State->NeedUnlock = Discovery.LockingFeature.Locked;
        State->NeedMbrDone =
            Discovery.LockingFeature.MbrEnabled && !Discovery.LockingFeature.MbrDone;
        if (State->NeedMbrDone && !Discovery.LockingFeature.MbrShadowSupported) {
            return EFI_UNSUPPORTED;
        }
    } else {
        NVME_ATA_SECURITY_STATUS Ata = {};
        Status = Security.ReadAtaSecurityStatus(&Ata);
        if (Status != EFI_SUCCESS) {
            return Status;
        }
        if (!Ata.ProtocolSupported || !Ata.SecurityFeature.Supported) {
            return EFI_UNSUPPORTED;
        }
        if (ForUnlock && !Ata.SecurityFeature.Enabled) {
            return EFI_NOT_READY;
        }
        State->NeedUnlock = Ata.SecurityFeature.Locked;
        if (ForUnlock && State->NeedUnlock
            && (Ata.SecurityFeature.Frozen || Ata.SecurityFeature.CountExpired)) {
            return EFI_ACCESS_DENIED;
        }
    }
    return EFI_SUCCESS;
}

EFI_STATUS EncodeRecord(CONST TPM_SEALED_BLOB *Blob, UINT8 *Record, UINTN *Size) {
    UINTN PayloadSize = TPM_SEALED_RECORD_MAX;
    EFI_STATUS Status = TPMBlob::Encode(Blob, Record + RecordHeaderSize, &PayloadSize);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    CopyMem(Record, "NVMEKEY1", 8);
    PutLe32(Record + 8, 1);
    PutLe32(Record + 12, (UINT32)PayloadSize);
    UINTN ContentSize = RecordHeaderSize + PayloadSize;
    if (!Sha256HashAll(Record, ContentSize, Record + ContentSize)) {
        return EFI_DEVICE_ERROR;
    }
    *Size = ContentSize + DigestSize;
    return EFI_SUCCESS;
}

EFI_STATUS DecodeRecord(CONST UINT8 *Record, UINTN Size, TPM_SEALED_BLOB *Blob) {
    ZeroMem(Blob, sizeof(*Blob));
    if (Size < RecordHeaderSize + DigestSize || Size > RecordMaximumSize
        || CompareMem(Record, "NVMEKEY1", 8) != 0 || GetLe32(Record + 8) != 1
        || GetLe32(Record + 12) != Size - RecordHeaderSize - DigestSize) {
        return EFI_COMPROMISED_DATA;
    }
    UINT8 Digest[DigestSize] = {};
    if (!Sha256HashAll(Record, Size - DigestSize, Digest)) {
        return EFI_DEVICE_ERROR;
    }
    // 完整性摘要用于发现损坏，不提供攻击者身份认证。
    if (CompareMem(Digest, Record + Size - DigestSize, DigestSize) != 0) {
        return EFI_COMPROMISED_DATA;
    }
    EFI_STATUS Status =
        TPMBlob::Decode(Record + RecordHeaderSize, Size - RecordHeaderSize - DigestSize, Blob);
    if (Status == EFI_SUCCESS && Blob->Sha256PcrMask != BIT15) {
        ZeroMem(Blob, sizeof(*Blob));
        return EFI_SECURITY_VIOLATION;
    }
    return Status;
}

EFI_STATUS CheckSecureBoot(EFI_RUNTIME_SERVICES *Runtime, BOOLEAN *Enabled) {
    CONST CHAR16 Name[] = {'S', 'e', 'c', 'u', 'r', 'e', 'B', 'o', 'o', 't', 0};
    NVRAMCommand Commands(Runtime);
    UINT8 Value = 0;
    UINTN Size = sizeof(Value);
    EFI_STATUS Status = Commands.GetVariable(Name, gEfiGlobalVariableGuid, NULL, &Size, &Value);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (Size != 1 || Value > 1) {
        return EFI_COMPROMISED_DATA;
    }
    *Enabled = Value == 1;
    return EFI_SUCCESS;
}

EFI_STATUS Finish(PhaseWindow &Phase, EFI_STATUS Status, BOOT_SECURITY_RESULT *Result) {
    Result->OperationStatus = Normalize(Status);
    UINT32 OperationRc = Result->TpmRc;
    Result->PhaseStatus = Phase.Close();
    if (Result->PhaseStatus != EFI_SUCCESS) {
        return Result->PhaseStatus == EFI_NOT_READY && EFI_ERROR(Result->OperationStatus)
                   ? Result->OperationStatus
                   : Result->PhaseStatus;
    }
    Result->TpmRc = OperationRc;
    return Result->OperationStatus;
}

EFI_STATUS Prepare(
    CONST BOOT_SECURITY_CONFIG &Config,
    CONST BOOT_SECURITY_SERVICES &Services,
    BOOT_SECURITY_RESULT *Result) {
    if (Result == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    *Result = {EFI_NOT_READY, EFI_NOT_READY, MAX_UINT32, FALSE};
    EFI_STATUS Status = ValidateBootSecurityConfig(Config);
    if (Status == EFI_SUCCESS
        && (Services.Boot == NULL || Services.Runtime == NULL || Services.Tcg2 == NULL)) {
        Status = EFI_INVALID_PARAMETER;
    }
    Result->OperationStatus = Status;
    return Status;
}
} // namespace BootSecurityInternal

EFI_STATUS ValidateBootSecurityConfig(IN CONST BOOT_SECURITY_CONFIG &Config) {
    if (!Config.Configured) {
        return EFI_UNSUPPORTED;
    }
    if ((Config.DiskSecurity != BOOT_DISK_SECURITY::TcgSsc
         && Config.DiskSecurity != BOOT_DISK_SECURITY::Ata)
        || Config.VariableName == NULL || Config.VariableName[0] == 0) {
        return EFI_INVALID_PARAMETER;
    }
    return EFI_SUCCESS;
}
