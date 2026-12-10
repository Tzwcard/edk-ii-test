/** @file
  Binary UEFI variable read/write/delete, migrated from UEFINVTest/NvVariable.c.
  Cherry-pick this file and UEFINvram-Migrate.cpp. No PoC dependency.
  INF: MdePkg; MemoryAllocationLib, BaseMemoryLib, UefiRuntimeServicesTableLib.
  CXX_FLAGS (module-local): -std=c++17 -ffreestanding -fno-exceptions -fno-rtti.
  No constructor/destructor writes. Call only before ExitBootServices.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef UEFI_NVRAM_MIGRATE_H_
#define UEFI_NVRAM_MIGRATE_H_

extern "C" {
#include <Uefi.h>
}

class UEFINvramMigrate {
public:
    // Name is borrowed and must outlive this object; GUID is copied.
    // Attributes: NV|BS (default), or NV|BS|RT. No authenticated/append writes.
    UEFINvramMigrate(
        IN CONST CHAR16 *Name, IN CONST EFI_GUID &VendorGuid,
        IN UINT32 Attributes = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS,
        IN EFI_RUNTIME_SERVICES *Runtime = NULL
    );

    // Caller owns the successful allocation and must FreePool(*Data).
    // Failure leaves Data=NULL, Size=0, Attributes=0. Maximum read: 64 KiB.
    EFI_STATUS Read(OUT UINT8 **Data, OUT UINTN *Size, OUT UINT32 *Attributes = NULL) const;
    // Nonempty binary payload, not a string. Refuses existing data by default.
    // Overwrite requires matching attributes. Probe + write is not atomic.
    EFI_STATUS Write(IN CONST VOID *Data, IN UINTN Size, IN BOOLEAN AllowOverwrite = FALSE) const;
    // Only this Name/GUID, with matching attributes; NOT_FOUND is returned as-is.
    EFI_STATUS Delete() const;

private:
    CONST CHAR16 *_name;
    EFI_GUID _vendor_guid;
    UINT32 _attributes;
    EFI_RUNTIME_SERVICES *_runtime;
    EFI_STATUS _Validate(VOID) const;
    EFI_STATUS _Probe(OUT UINT32 *Attributes, OUT UINTN *Size) const;
};

#endif
