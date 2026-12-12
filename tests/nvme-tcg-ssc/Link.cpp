// Link-only fixture. No protocol lookup, disk access or TPM/NVRAM operation.
#include "../../MyPkg/Application/NVMe/NVMeSecurity.h"

extern "C" EFI_STATUS EFIAPI UefiMain(EFI_HANDLE, EFI_SYSTEM_TABLE *) {
    NVMeCommand Commands(NULL); // retain constructor and adapter callbacks, no I/O
    NVMeSecurity Disk(Commands);
    NVMeCommand *volatile KeepCommands = &Commands;
    NVMeSecurity *volatile Keep = &Disk;
    using IdentityType = EFI_STATUS (NVMeCommand::*)(NVME_IDENTITY *);
    using ProtocolsType = EFI_STATUS (NVMeSecurity::*)(NVME_SECURITY_PROTOCOLS *);
    using DiscoveryType = EFI_STATUS (NVMeSecurity::*)(NVME_TCG_DISCOVERY *);
    using AtaType = EFI_STATUS (NVMeSecurity::*)(NVME_ATA_SECURITY_STATUS *);
    using RangeType = EFI_STATUS (NVMeSecurity::*)(CONST UINT8 *, UINT32, TCG_SECURITY_GLOBAL_RANGE *);
    using ActionType = EFI_STATUS (NVMeSecurity::*)(CONST UINT8 *, UINT32);
    IdentityType volatile Identity = &NVMeCommand::ReadIdentity;
    ProtocolsType volatile Protocols = &NVMeSecurity::ReadSecurityProtocols;
    DiscoveryType volatile Discovery = &NVMeSecurity::ReadDiscovery;
    AtaType volatile Ata = &NVMeSecurity::ReadAtaSecurityStatus;
    RangeType volatile Range = &NVMeSecurity::ReadGlobalRangeUser1;
    ActionType volatile Unlock = &NVMeSecurity::UnlockGlobalRangeUser1;
    ActionType volatile Done = &NVMeSecurity::SetMbrDoneUser1;
    ActionType volatile AtaUnlock = &NVMeSecurity::UnlockAtaUser;
    (VOID)Identity; (VOID)Discovery; (VOID)Ata; (VOID)Range; (VOID)Unlock; (VOID)Done; (VOID)AtaUnlock;
    (VOID)Protocols;
    EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *volatile Transport = KeepCommands->GetSecurityCommandProtocol();
    (VOID)Transport;
    return Keep->HasTcgResult() ? EFI_DEVICE_ERROR : EFI_SUCCESS;
}
