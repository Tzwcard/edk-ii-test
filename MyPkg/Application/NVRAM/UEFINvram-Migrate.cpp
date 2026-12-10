/** @file
  Explicit operations on a caller-selected application variable only.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "UEFINvram-Migrate.h"
extern "C" {
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
}

namespace {
constexpr UINTN MaxVariableSize = 64 * 1024;
constexpr UINT32 NvBs = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS;
}

UEFINvramMigrate::UEFINvramMigrate(
    IN CONST CHAR16 *Name, IN CONST EFI_GUID &VendorGuid,
    IN UINT32 Attributes, IN EFI_RUNTIME_SERVICES *Runtime
) : _name(Name), _vendor_guid(VendorGuid), _attributes(Attributes),
    _runtime(Runtime != NULL ? Runtime : gRT) {
}

EFI_STATUS UEFINvramMigrate::_Validate(VOID) const {
    if (_name == NULL || _name[0] == 0 ||
        (_attributes != NvBs && _attributes != (NvBs | EFI_VARIABLE_RUNTIME_ACCESS))) {
        return EFI_INVALID_PARAMETER;
    }
    if (_runtime == NULL || _runtime->GetVariable == NULL) {
        return EFI_UNSUPPORTED;
    }
    return EFI_SUCCESS;
}

EFI_STATUS UEFINvramMigrate::_Probe(OUT UINT32 *Attributes, OUT UINTN *Size) const {
    *Attributes = 0;
    *Size = 0;
    EFI_STATUS Status = _runtime->GetVariable(
        (CHAR16 *)_name, (EFI_GUID *)&_vendor_guid, Attributes, Size, NULL
    );
    if (Status == EFI_BUFFER_TOO_SMALL) {
        return (*Size == 0 || *Size > MaxVariableSize) ? EFI_BAD_BUFFER_SIZE : EFI_SUCCESS;
    }
    return EFI_ERROR(Status) ? Status : EFI_COMPROMISED_DATA;
}

EFI_STATUS UEFINvramMigrate::Read(OUT UINT8 **Data, OUT UINTN *Size, OUT UINT32 *Attributes) const {
    if (Data == NULL || Size == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    *Data = NULL;
    *Size = 0;
    if (Attributes != NULL) {
        *Attributes = 0;
    }
    EFI_STATUS Status = _Validate();
    if (EFI_ERROR(Status)) {
        return Status;
    }
    // Same bounded growth-race handling as the tested PoC.
    for (UINTN Attempt = 0; Attempt < 3; Attempt++) {
        UINT32 Flags;
        UINTN Needed;
        Status = _Probe(&Flags, &Needed);
        if (EFI_ERROR(Status)) {
            return Status;
        }
        UINTN Allocated = Needed;
        UINT8 *Buffer = (UINT8 *)AllocatePool(Allocated);
        if (Buffer == NULL) {
            return EFI_OUT_OF_RESOURCES;
        }
        Status = _runtime->GetVariable(
            (CHAR16 *)_name, (EFI_GUID *)&_vendor_guid, &Flags, &Needed, Buffer
        );
        if (Status == EFI_SUCCESS && Needed > 0 && Needed <= Allocated) {
            *Data = Buffer;
            *Size = Needed;
            if (Attributes != NULL) {
                *Attributes = Flags;
            }
            return EFI_SUCCESS;
        }
        FreePool(Buffer);
        if (Status != EFI_BUFFER_TOO_SMALL) {
            return EFI_ERROR(Status) ? Status : EFI_COMPROMISED_DATA;
        }
    }
    return EFI_ABORTED;
}

EFI_STATUS UEFINvramMigrate::Write(
    IN CONST VOID *Data, IN UINTN Size, IN BOOLEAN AllowOverwrite
) const {
    if (Data == NULL || Size == 0 || Size > MaxVariableSize) {
        return EFI_INVALID_PARAMETER;
    }
    EFI_STATUS Status = _Validate();
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (_runtime->SetVariable == NULL) {
        return EFI_UNSUPPORTED;
    }
    UINT32 ExistingAttributes;
    UINTN ExistingSize;
    Status = _Probe(&ExistingAttributes, &ExistingSize);
    if (Status == EFI_SUCCESS) {
        if (!AllowOverwrite) {
            return EFI_ALREADY_STARTED;
        }
        if (ExistingAttributes != _attributes) {
            return EFI_ACCESS_DENIED;
        }
    } else if (Status != EFI_NOT_FOUND) {
        return Status;
    }
    Status = _runtime->SetVariable(
        (CHAR16 *)_name, (EFI_GUID *)&_vendor_guid, _attributes, Size, (VOID *)Data
    );
    return Status == EFI_SUCCESS || EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
}

EFI_STATUS UEFINvramMigrate::Delete() const {
    EFI_STATUS Status = _Validate();
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (_runtime->SetVariable == NULL) {
        return EFI_UNSUPPORTED;
    }
    UINT32 ExistingAttributes;
    UINTN ExistingSize;
    Status = _Probe(&ExistingAttributes, &ExistingSize);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (ExistingAttributes != _attributes) {
        return EFI_ACCESS_DENIED;
    }
    Status = _runtime->SetVariable((CHAR16 *)_name, (EFI_GUID *)&_vendor_guid, 0, 0, NULL);
    return Status == EFI_SUCCESS || EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
}
