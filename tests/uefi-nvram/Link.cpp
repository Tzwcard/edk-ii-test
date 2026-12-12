// Link-only fixture. No GetVariable/SetVariable calls are executed.
#include "../../MyPkg/Application/NVRAM/UEFINvram.h"

extern "C" EFI_STATUS EFIAPI UefiMain(EFI_HANDLE, EFI_SYSTEM_TABLE *) {
    NVRAMCommand Commands;
    EFI_GUID Guid = {};
    CHAR16 Name[] = { 'T', 'e', 's', 't', 0 };
    UEFINvram Variable(Name, Guid);
    NVRAMCommand *volatile KeepCommands = &Commands;
    UEFINvram *volatile KeepVariable = &Variable;
    using GetType = EFI_STATUS (NVRAMCommand::*)(CONST CHAR16 *, CONST EFI_GUID &,
        UINT32 *, UINTN *, VOID *) const;
    using SetType = EFI_STATUS (NVRAMCommand::*)(CONST CHAR16 *, CONST EFI_GUID &,
        UINT32, UINTN, CONST VOID *) const;
    using RawDeleteType = EFI_STATUS (NVRAMCommand::*)(CONST CHAR16 *, CONST EFI_GUID &) const;
    using ReadType = EFI_STATUS (UEFINvram::*)(UINT8 **, UINTN *, UINT32 *) const;
    using WriteType = EFI_STATUS (UEFINvram::*)(CONST VOID *, UINTN, BOOLEAN) const;
    using DeleteType = EFI_STATUS (UEFINvram::*)() const;
    GetType volatile Get = &NVRAMCommand::GetVariable;
    SetType volatile Set = &NVRAMCommand::SetVariable;
    RawDeleteType volatile RawDelete = &NVRAMCommand::DeleteVariable;
    ReadType volatile Read = &UEFINvram::Read;
    WriteType volatile Write = &UEFINvram::Write;
    DeleteType volatile Delete = &UEFINvram::Delete;
    (VOID)KeepCommands; (VOID)KeepVariable;
    (VOID)Get; (VOID)Set; (VOID)RawDelete; (VOID)Read; (VOID)Write; (VOID)Delete;
    return EFI_SUCCESS;
}
