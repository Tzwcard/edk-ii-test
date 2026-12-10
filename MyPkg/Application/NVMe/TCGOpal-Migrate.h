/** @file
  User1-only Global Range unlock and MBRControl.Done, from OpalTest's tested paths.
  Cherry-pick this file and TCGOpal-Migrate.cpp. No PoC/Application dependencies.
  INF packages: MdePkg, SecurityPkg. Libraries: BaseLib, BaseMemoryLib,
  MemoryAllocationLib, DebugLib, UefiBootServicesTableLib, TcgStorageOpalLib,
  TcgStorageCoreLib (the Opal library also needs a platform TimerLib mapping).
  CXX_FLAGS (module-local): -std=c++17 -ffreestanding -fno-exceptions -fno-rtti.
  No disk enumeration, PIN derivation, PIN changes, ACE changes, activation,
  locking, erase, Revert, PBA upload, or automatic Admin1 fallback.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef TCG_OPAL_MIGRATE_H_
#define TCG_OPAL_MIGRATE_H_

extern "C" {
#include <Uefi.h>
#include <Library/TcgStorageOpalLib.h>
}

struct TCG_OPAL_MIGRATE_RESULT {
    TCG_RESULT Result;
    UINT8 MethodStatus;
    TCG_RESULT EndResult;
    EFI_STATUS TransportStatus;
};

class TCGOpalMigrate {
public:
    // Borrow the actual disk's SSCP. MediaId, IoAlign come from its BlockIo
    // media; BaseComId comes from Discovery, never assume a fixed ComID.
    // Constructors/destructors perform NO disk I/O. Before ExitBootServices only.
    TCGOpalMigrate(
        IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *Sscp, IN UINT32 MediaId,
        IN UINT16 BaseComId, IN UINTN IoAlign = 1
    );
    ~TCGOpalMigrate();
    TCGOpalMigrate(const TCGOpalMigrate&) = delete;
    TCGOpalMigrate& operator=(const TCGOpalMigrate&) = delete;

    // Raw 1..32-byte PIN; binary/embedded NUL is supported. No password retries.
    // Clears only Global Range ReadLocked/WriteLocked; not enables or geometry.
    EFI_STATUS UnlockUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize);
    // Sets only MBRControl.Done=TRUE. Does not unlock or alter Enable/reset policy.
    // User1 MUST already have the disk-side ACE for this column; denial is final.
    EFI_STATUS MbrDoneUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize);
    // Separate diagnostics preserve method failure even if EndSession succeeds.
    CONST TCG_OPAL_MIGRATE_RESULT &GetLastResult() const;

private:
    struct ALIGNED_SSCP {
        EFI_STORAGE_SECURITY_COMMAND_PROTOCOL Protocol; // first member for callbacks
        TCGOpalMigrate *Owner;
    };
    EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *_backend;
    UINT32 _media_id;
    UINT16 _base_com_id;
    UINTN _io_align;
    ALIGNED_SSCP _aligned;
    OPAL_SESSION _session;
    TCG_OPAL_MIGRATE_RESULT _result;

    static VOID _Wipe(IN OUT VOID *Data, IN UINTN Size);
    static EFI_STATUS EFIAPI _AlignedSend(
        IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *This, IN UINT32 MediaId, IN UINT64 Timeout,
        IN UINT8 Protocol, IN UINT16 Specific, IN UINTN Size, IN VOID *Data
    );
    static EFI_STATUS EFIAPI _AlignedReceive(
        IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *This, IN UINT32 MediaId, IN UINT64 Timeout,
        IN UINT8 Protocol, IN UINT16 Specific, IN UINTN Size, OUT VOID *Data, OUT UINTN *Transferred
    );
    EFI_STATUS _StartUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize);
    EFI_STATUS _EndSession(IN EFI_STATUS Status);
    EFI_STATUS _MethodResult(IN TCG_RESULT Result, IN UINT8 MethodStatus);
    TCG_RESULT _Exchange(IN OUT UINT8 Buffer[512], IN UINT32 SendSize);
    TCG_RESULT _SetMbrDone(VOID);
};

#endif
