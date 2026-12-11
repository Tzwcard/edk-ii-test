/** @file
  对调用者指定的应用变量执行显式操作。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "UEFINvram.h"
extern "C" {
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
}

namespace {
constexpr UINT32 NvBs = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS;
}

UEFINvram::UEFINvram(
    IN CONST CHAR16 *Name, IN CONST EFI_GUID &VendorGuid,
    IN UINT32 Attributes, IN EFI_RUNTIME_SERVICES *Runtime
) : _name(Name), _vendor_guid(VendorGuid), _attributes(Attributes),
    _commands(Runtime) {
}

EFI_STATUS UEFINvram::_Validate(VOID) const {
    if (_name == NULL || _name[0] == 0 ||
        (_attributes != NvBs && _attributes != (NvBs | EFI_VARIABLE_RUNTIME_ACCESS))) {
        return EFI_INVALID_PARAMETER;
    }
    return EFI_SUCCESS;
}

EFI_STATUS UEFINvram::_QueryInfo(OUT UINT32 *Attributes, OUT UINTN *Size) const {
    *Attributes = 0;
    *Size = 0;
    EFI_STATUS Status = _commands.GetVariable(_name, _vendor_guid, Attributes, Size, NULL);
    if (Status == EFI_BUFFER_TOO_SMALL) {
        return *Size == 0 ? EFI_COMPROMISED_DATA : EFI_SUCCESS;
    }
    if (Status == EFI_SUCCESS) {
        return *Size == 0 ? EFI_SUCCESS : EFI_COMPROMISED_DATA;
    }
    return EFI_ERROR(Status) ? Status : EFI_COMPROMISED_DATA;
}

EFI_STATUS UEFINvram::Read(OUT UINT8 **Data, OUT UINTN *Size, OUT UINT32 *Attributes) const {
    if (Data != NULL) {
        *Data = NULL;
    }
    if (Size != NULL) {
        *Size = 0;
    }
    if (Attributes != NULL) {
        *Attributes = 0;
    }
    if (Data == NULL || Size == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    EFI_STATUS Status = _Validate();
    if (EFI_ERROR(Status)) {
        return Status;
    }
    // 探测后变量可能增长，最多尝试三次分配和读取。
    for (UINTN Attempt = 0; Attempt < 3; Attempt++) {
        UINT32 Flags;
        UINTN Needed;
        Status = _QueryInfo(&Flags, &Needed);
        if (EFI_ERROR(Status)) {
            return Status;
        }
        if (Needed == 0 || Needed > MaximumSize) {
            return EFI_BAD_BUFFER_SIZE;
        }
        UINTN Allocated = Needed;
        UINT8 *Buffer = (UINT8 *)AllocatePool(Allocated);
        if (Buffer == NULL) {
            return EFI_OUT_OF_RESOURCES;
        }
        Status = _commands.GetVariable(_name, _vendor_guid, &Flags, &Needed, Buffer);
        if (Status == EFI_SUCCESS && Needed > 0 && Needed <= Allocated) {
            *Data = Buffer;
            *Size = Needed;
            if (Attributes != NULL) {
                *Attributes = Flags;
            }
            return EFI_SUCCESS;
        }
        ZeroMem(Buffer, Allocated);
        FreePool(Buffer);
        if (Status != EFI_BUFFER_TOO_SMALL) {
            return EFI_ERROR(Status) ? Status : EFI_COMPROMISED_DATA;
        }
    }
    return EFI_ABORTED;
}

EFI_STATUS UEFINvram::Write(
    IN CONST VOID *Data, IN UINTN Size, IN BOOLEAN AllowOverwrite
) const {
    if (Data == NULL || Size == 0 || Size > MaximumSize) {
        return EFI_INVALID_PARAMETER;
    }
    EFI_STATUS Status = _Validate();
    if (EFI_ERROR(Status)) {
        return Status;
    }
    UINT32 ExistingAttributes;
    UINTN ExistingSize;
    Status = _QueryInfo(&ExistingAttributes, &ExistingSize);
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
    return _commands.SetVariable(_name, _vendor_guid, _attributes, Size, Data);
}

EFI_STATUS UEFINvram::Delete() const {
    EFI_STATUS Status = _Validate();
    if (EFI_ERROR(Status)) {
        return Status;
    }
    UINT32 ExistingAttributes;
    UINTN ExistingSize;
    Status = _QueryInfo(&ExistingAttributes, &ExistingSize);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (ExistingAttributes != _attributes) {
        return EFI_ACCESS_DENIED;
    }
    return _commands.DeleteVariable(_name, _vendor_guid);
}
