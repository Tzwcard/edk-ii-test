/** @file
  转发 UEFI 运行时服务调用，不制定变量归属策略。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "NVRAMCommand.h"
extern "C" {
#include <Library/UefiRuntimeServicesTableLib.h>
}

NVRAMCommand::NVRAMCommand(IN EFI_RUNTIME_SERVICES *Runtime)
    : _runtime(Runtime != NULL ? Runtime : gRT) {
}

EFI_STATUS NVRAMCommand::GetVariable(
    IN CONST CHAR16 *Name, IN CONST EFI_GUID &VendorGuid,
    OUT UINT32 *Attributes, IN OUT UINTN *Size, OUT VOID *Data
) const {
    if (Attributes != NULL) {
        *Attributes = 0;
    }
    if (Size == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    if (Name == NULL || Name[0] == 0 || (Data == NULL && *Size != 0)) {
        *Size = 0;
        return EFI_INVALID_PARAMETER;
    }
    if (_runtime == NULL || _runtime->GetVariable == NULL) {
        *Size = 0;
        return EFI_UNSUPPORTED;
    }
    EFI_GUID Guid = VendorGuid;
    UINT32 Flags = 0;
    EFI_STATUS Status = _runtime->GetVariable((CHAR16 *)Name, &Guid, &Flags, Size, Data);
    if (Status != EFI_SUCCESS && !EFI_ERROR(Status)) {
        Status = EFI_DEVICE_ERROR; // 警告状态不视为变量读取成功
    }
    if (Status == EFI_SUCCESS || Status == EFI_BUFFER_TOO_SMALL) {
        if (Attributes != NULL) {
            *Attributes = Flags;
        }
    } else {
        *Size = 0;
    }
    return Status;
}

EFI_STATUS NVRAMCommand::SetVariable(
    IN CONST CHAR16 *Name, IN CONST EFI_GUID &VendorGuid, IN UINT32 Attributes,
    IN UINTN Size, IN CONST VOID *Data
) const {
    if (Name == NULL || Name[0] == 0 || Size == 0 || Data == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    if (_runtime == NULL || _runtime->SetVariable == NULL) {
        return EFI_UNSUPPORTED;
    }
    EFI_GUID Guid = VendorGuid;
    EFI_STATUS Status = _runtime->SetVariable((CHAR16 *)Name, &Guid, Attributes, Size, (VOID *)Data);
    return Status == EFI_SUCCESS || EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
}

EFI_STATUS NVRAMCommand::DeleteVariable(
    IN CONST CHAR16 *Name, IN CONST EFI_GUID &VendorGuid
) const {
    if (Name == NULL || Name[0] == 0) {
        return EFI_INVALID_PARAMETER;
    }
    if (_runtime == NULL || _runtime->SetVariable == NULL) {
        return EFI_UNSUPPORTED;
    }
    EFI_GUID Guid = VendorGuid;
    EFI_STATUS Status = _runtime->SetVariable((CHAR16 *)Name, &Guid, 0, 0, NULL);
    return Status == EFI_SUCCESS || EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
}
