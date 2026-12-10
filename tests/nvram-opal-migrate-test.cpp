/* Pure mocks + real EDK Core token builders/parsers. No firmware/disk I/O. */
#include "../MyPkg/Application/NVRAM/UEFINvram-Migrate.h"
#include "../MyPkg/Application/NVMe/TCGOpal-Migrate.h"
extern "C" {
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
}
#include <cassert>
#include <cstdio>
#include <stdlib.h>
#include <cstring>

static EFI_BOOT_SERVICES Boot = {};
static EFI_RUNTIME_SERVICES Runtime = {};
EFI_BOOT_SERVICES *gBS = &Boot;
EFI_RUNTIME_SERVICES *gRT = &Runtime;
static UINTN Outstanding, Allocations, FailAllocateAt;
VOID *EFIAPI ZeroMem(VOID *Data, UINTN Size) { return memset(Data, 0, Size); }
VOID *EFIAPI CopyMem(VOID *To, CONST VOID *From, UINTN Size) { return memcpy(To, From, Size); }
UINT16 EFIAPI SwapBytes16(UINT16 Value) { return __builtin_bswap16(Value); }
UINT32 EFIAPI SwapBytes32(UINT32 Value) { return __builtin_bswap32(Value); }
UINT64 EFIAPI SwapBytes64(UINT64 Value) { return __builtin_bswap64(Value); }
UINT64 EFIAPI LShiftU64(UINT64 Value, UINTN Count) { return Value << Count; }
VOID *EFIAPI AllocatePool(UINTN Size) {
    if (++Allocations == FailAllocateAt) { return NULL; }
    VOID *Data = malloc(Size); assert(Data != NULL); Outstanding++; return Data;
}
VOID EFIAPI FreePool(VOID *Data) {
    assert(Data != NULL && Outstanding != 0); Outstanding--; free(Data);
}
VOID *EFIAPI AllocateAlignedPages(UINTN Pages, UINTN Alignment) {
    if (++Allocations == FailAllocateAt) { return NULL; }
    assert(Pages != 0 && Alignment >= EFI_PAGE_SIZE);
    VOID *Data = aligned_alloc(Alignment, ALIGN_VALUE(Pages * EFI_PAGE_SIZE, Alignment));
    assert(Data != NULL); Outstanding++; return Data;
}
VOID EFIAPI FreeAlignedPages(VOID *Data, UINTN Pages) {
    for (UINTN Index = 0; Index < Pages * EFI_PAGE_SIZE; Index++) {
        assert(((UINT8 *)Data)[Index] == 0); // credential-bearing bounce buffers wiped
    }
    FreePool(Data);
}

// ---------- UEFI variable mock ----------
static CHAR16 VariableName[] = { 'A', 'p', 'p', 0 };
static EFI_GUID Vendor = { 0x12345678, 0, 0, {} };
static UINT8 Stored[32] = {};
static UINTN StoredSize;
static UINT32 StoredAttributes;
static unsigned Gets, Writes, Deletes, NvFault;
static BOOLEAN Exists;
static EFI_STATUS EFIAPI GetVariable(
    CHAR16 *Name, EFI_GUID *Guid, UINT32 *Attributes, UINTN *Size, VOID *Data
) {
    assert(Name == VariableName && memcmp(Guid, &Vendor, sizeof(Vendor)) == 0); Gets++;
    if (!Exists) { return EFI_NOT_FOUND; }
    *Attributes = StoredAttributes;
    if (Data == NULL) {
        *Size = NvFault == 1 ? 65537 : StoredSize;
        return NvFault == 2 ? EFI_WARN_UNKNOWN_GLYPH : EFI_BUFFER_TOO_SMALL;
    }
    if (NvFault == 3) { *Size += 1; return EFI_SUCCESS; } // impossible successful size
    if (NvFault == 4) { *Size = 0; return EFI_SUCCESS; }
    if (NvFault == 5) { *Size += 1; return EFI_BUFFER_TOO_SMALL; } // repeated growth
    if (*Size < StoredSize) { *Size = StoredSize; return EFI_BUFFER_TOO_SMALL; }
    memcpy(Data, Stored, StoredSize); *Size = StoredSize; return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI SetVariable(
    CHAR16 *Name, EFI_GUID *Guid, UINT32 Attributes, UINTN Size, VOID *Data
) {
    assert(Name == VariableName && memcmp(Guid, &Vendor, sizeof(Vendor)) == 0);
    if (NvFault == 6) { return EFI_OUT_OF_RESOURCES; }
    if (Size == 0) {
        assert(Attributes == 0 && Data == NULL); Deletes++; Exists = FALSE;
    } else {
        assert(Size <= sizeof(Stored) && Data != NULL); Writes++; Exists = TRUE;
        memcpy(Stored, Data, Size); StoredSize = Size; StoredAttributes = Attributes;
    }
    return EFI_SUCCESS;
}
static void TestNvram() {
    Runtime.GetVariable = GetVariable; Runtime.SetVariable = SetVariable;
    UINT8 Payload[] = { 0, 1, 0, 0xFF }, *ReadData = NULL;
    UINTN Size = 123; UINT32 Attributes = 123;
    UEFINvramMigrate Nv(VariableName, Vendor);
    assert(Gets == 0 && Writes == 0 && Deletes == 0);
    assert(Nv.Read(&ReadData, &Size, &Attributes) == EFI_NOT_FOUND);
    assert(ReadData == NULL && Size == 0 && Attributes == 0);
    assert(Nv.Write(Payload, sizeof(Payload)) == EFI_SUCCESS && Writes == 1);
    assert(Nv.Read(&ReadData, &Size, &Attributes) == EFI_SUCCESS);
    assert(Size == sizeof(Payload) && Attributes == 3 && memcmp(ReadData, Payload, Size) == 0);
    FreePool(ReadData);
    assert(Nv.Write(Payload, sizeof(Payload)) == EFI_ALREADY_STARTED && Writes == 1);
    assert(Nv.Write(Payload, sizeof(Payload), TRUE) == EFI_SUCCESS && Writes == 2);
    StoredAttributes = 7;
    assert(Nv.Write(Payload, sizeof(Payload), TRUE) == EFI_ACCESS_DENIED && Writes == 2);
    assert(Nv.Delete() == EFI_ACCESS_DENIED && Deletes == 0);
    UEFINvramMigrate RtNv(VariableName, Vendor, 7, &Runtime);
    assert(RtNv.Write(Payload, sizeof(Payload), TRUE) == EFI_SUCCESS);
    assert(RtNv.Delete() == EFI_SUCCESS && Deletes == 1);
    assert(RtNv.Delete() == EFI_NOT_FOUND && Deletes == 1);
    assert(Nv.Write(NULL, 4) == EFI_INVALID_PARAMETER);
    assert(Nv.Write(Payload, 0) == EFI_INVALID_PARAMETER && Deletes == 1);
    assert(Nv.Write(Payload, sizeof(Payload)) == EFI_SUCCESS);
    for (NvFault = 1; NvFault <= 5; NvFault++) {
        UINTN Before = Allocations;
        EFI_STATUS Status = Nv.Read(&ReadData, &Size, &Attributes);
        assert(EFI_ERROR(Status) && ReadData == NULL && Size == 0 && Attributes == 0 && Outstanding == 0);
        if (NvFault == 5) { assert(Status == EFI_ABORTED && Allocations == Before + 3); }
    }
    NvFault = 6;
    assert(Nv.Write(Payload, sizeof(Payload), TRUE) == EFI_OUT_OF_RESOURCES);
    assert(Nv.Delete() == EFI_OUT_OF_RESOURCES);
    NvFault = 0; FailAllocateAt = Allocations + 1;
    assert(Nv.Read(&ReadData, &Size) == EFI_OUT_OF_RESOURCES && Outstanding == 0);
    FailAllocateAt = 0;
    assert(Nv.Delete() == EFI_SUCCESS);
    puts("PASS: NVRAM binary read/write/delete, scoped Name/GUID, overwrite/attribute guards, growth limits and allocation failures.");
}

// ---------- User1-only OPAL mocks ----------
static EFI_STORAGE_SECURITY_COMMAND_PROTOCOL Sscp = {};
static UINT8 Pin[32] = { 0, 1, 0xFF }; // embedded NUL, no text conversion
static unsigned Starts, Ends, Unlocks, Sends, Receives, Stalls;
static unsigned OpalFault, Busy;
#define TC(Call) assert((Call) == TcgResultSuccess)
static EFI_STATUS EFIAPI Stall(UINTN Delay) {
    assert(Delay == 10000); Stalls++; return EFI_SUCCESS;
}
TCG_RESULT EFIAPI OpalStartSession(
    OPAL_SESSION *Session, TCG_UID Sp, BOOLEAN Write, UINT32 Size,
    CONST VOID *Password, TCG_UID Authority, UINT8 *MethodStatus
) {
    assert(Sp == OPAL_UID_LOCKING_SP && Write && Authority == OPAL_LOCKING_SP_USER1_AUTHORITY);
    assert(Size == sizeof(Pin) && memcmp(Password, Pin, Size) == 0);
    assert(Session->MediaId == 7 && Session->OpalBaseComId == 0x1001);
    Starts++; Session->HostSessionId = 5; Session->TperSessionId = 6;
    *MethodStatus = OpalFault == 1 ? TCG_METHOD_STATUS_CODE_NOT_AUTHORIZED : 0;
    return TcgResultSuccess;
}
TCG_RESULT EFIAPI OpalEndSession(OPAL_SESSION *) {
    Ends++; return OpalFault == 2 ? TcgResultFailure : TcgResultSuccess;
}
TCG_RESULT EFIAPI OpalUpdateGlobalLockingRange(
    OPAL_SESSION *, BOOLEAN ReadLocked, BOOLEAN WriteLocked, UINT8 *MethodStatus
) {
    assert(!ReadLocked && !WriteLocked); Unlocks++;
    *MethodStatus = OpalFault == 3 ? TCG_METHOD_STATUS_CODE_NOT_AUTHORIZED : 0;
    return TcgResultSuccess;
}
static EFI_STATUS EFIAPI Send(
    EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *, UINT32 MediaId, UINT64 Timeout,
    UINT8 Protocol, UINT16 Specific, UINTN Size, VOID *Buffer
) {
    assert(MediaId == 7 && Timeout == 50000000 && Protocol == 1 && Specific == SwapBytes16(0x1001));
    assert(Size == 512 && (UINTN)Buffer % 8192 == 0); Sends++;
    if (OpalFault == 4) { return EFI_TIMEOUT; }
    TCG_PARSE_STRUCT Parse; TCG_UID Row, Method; UINT32 Column; BOOLEAN Done;
    TC(TcgInitTcgParseStruct(&Parse, Buffer, (UINT32)Size));
    TC(TcgGetNextCall(&Parse)); TC(TcgGetNextTcgUid(&Parse, &Row)); TC(TcgGetNextTcgUid(&Parse, &Method));
    assert(Row == TCG_TO_UID(0, 0, 8, 3, 0, 0, 0, 1) && Method == TCG_UID_METHOD_SET);
    TC(TcgGetNextStartList(&Parse)); TC(TcgGetNextStartName(&Parse));
    TC(TcgGetNextUINT32(&Parse, &Column)); assert(Column == 1); // Values
    TC(TcgGetNextStartList(&Parse)); TC(TcgGetNextStartName(&Parse));
    TC(TcgGetNextUINT32(&Parse, &Column)); assert(Column == 2); // ONLY Done, not Enable
    TC(TcgGetNextBOOLEAN(&Parse, &Done)); assert(Done);
    TC(TcgGetNextEndName(&Parse)); TC(TcgGetNextEndList(&Parse)); TC(TcgGetNextEndName(&Parse));
    TC(TcgGetNextEndList(&Parse)); TC(TcgGetNextEndOfData(&Parse)); // no other writes
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI Receive(
    EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *, UINT32 MediaId, UINT64 Timeout,
    UINT8 Protocol, UINT16 Specific, UINTN Capacity, VOID *Buffer, UINTN *Actual
) {
    assert(MediaId == 7 && Timeout == 50000000 && Protocol == 1 && Specific == SwapBytes16(0x1001));
    assert(Capacity == 512 && (UINTN)Buffer % 8192 == 0); Receives++;
    if (OpalFault == 5) { *Actual = 513; return EFI_SUCCESS; }
    if (Busy != 0) {
        ((TCG_COM_PACKET *)Buffer)->OutstandingDataBE = SwapBytes32(1);
        *Actual = 512; Busy--; return EFI_SUCCESS;
    }
    TCG_CREATE_STRUCT Create; UINT32 Size;
    TC(TcgInitTcgCreateStruct(&Create, Buffer, 512));
    TC(TcgStartComPacket(&Create, 0x1001, 0));
    TC(TcgStartPacket(&Create, OpalFault == 6 ? 99 : 6, 5, 0, 0, 0));
    TC(TcgStartSubPacket(&Create, 0));
    TC(TcgAddStartList(&Create)); TC(TcgAddEndList(&Create)); TC(TcgAddEndOfData(&Create));
    TC(TcgAddStartList(&Create));
    TC(TcgAddUINT8(&Create, OpalFault == 7 ? TCG_METHOD_STATUS_CODE_NOT_AUTHORIZED : 0));
    TC(TcgAddUINT8(&Create, 0)); TC(TcgAddUINT8(&Create, 0)); TC(TcgAddEndList(&Create));
    TC(TcgEndSubPacket(&Create)); TC(TcgEndPacket(&Create)); TC(TcgEndComPacket(&Create, &Size));
    *Actual = Size; return EFI_SUCCESS;
}
static void ResetOpal(unsigned Fault = 0) {
    assert(Outstanding == 0); Starts = Ends = Unlocks = Sends = Receives = Stalls = Busy = 0;
    OpalFault = Fault; FailAllocateAt = 0;
}
static void TestOpal() {
    Sscp.SendData = Send; Sscp.ReceiveData = Receive; Boot.Stall = Stall;
    TCGOpalMigrate Opal(&Sscp, 7, 0x1001, 8192);
    assert(Starts == 0);
    assert(Opal.UnlockUser1(Pin, sizeof(Pin)) == EFI_SUCCESS);
    assert(Starts == 1 && Ends == 1 && Unlocks == 1 && Sends == 0);
    ResetOpal();
    assert(Opal.MbrDoneUser1(Pin, sizeof(Pin)) == EFI_SUCCESS);
    assert(Starts == 1 && Ends == 1 && Sends == 1 && Receives == 1 && Outstanding == 0);
    ResetOpal(1);
    assert(Opal.UnlockUser1(Pin, sizeof(Pin)) == EFI_ACCESS_DENIED && Starts == 1 && Ends == 0 && Unlocks == 0);
    ResetOpal(3);
    assert(Opal.UnlockUser1(Pin, sizeof(Pin)) == EFI_ACCESS_DENIED && Starts == 1 && Ends == 1);
    ResetOpal(7); // User1 lacks MBR Done ACE: never try Admin1 or edit ACEs.
    assert(Opal.MbrDoneUser1(Pin, sizeof(Pin)) == EFI_ACCESS_DENIED);
    assert(Starts == 1 && Ends == 1 && Sends == 1 && Opal.GetLastResult().MethodStatus == 1);
    for (unsigned Fault = 2; Fault <= 6; Fault++) {
        if (Fault == 3) { continue; }
        ResetOpal(Fault);
        assert(EFI_ERROR(Opal.MbrDoneUser1(Pin, sizeof(Pin))));
        assert(Starts == 1 && Ends == 1 && Sends == 1 && Outstanding == 0);
    }
    ResetOpal(); Busy = 2;
    assert(Opal.MbrDoneUser1(Pin, sizeof(Pin)) == EFI_SUCCESS && Sends == 1 && Receives == 3 && Stalls == 2);
    ResetOpal(); Busy = 501;
    assert(Opal.MbrDoneUser1(Pin, sizeof(Pin)) == EFI_TIMEOUT && Sends == 1 && Receives == 500 && Ends == 1);
    for (UINTN Failure = 1; Failure <= 2; Failure++) {
        ResetOpal(); FailAllocateAt = Allocations + Failure;
        assert(Opal.MbrDoneUser1(Pin, sizeof(Pin)) == EFI_OUT_OF_RESOURCES);
        assert(Starts == 1 && Ends == 1 && Outstanding == 0);
    }
    ResetOpal();
    assert(Opal.UnlockUser1(NULL, 32) == EFI_INVALID_PARAMETER);
    assert(Opal.MbrDoneUser1(Pin, 33) == EFI_INVALID_PARAMETER && Starts == 0);
    TCGOpalMigrate BadAlignment(&Sscp, 7, 0x1001, 3);
    assert(BadAlignment.UnlockUser1(Pin, 32) == EFI_UNSUPPORTED && Starts == 0);
    puts("PASS: User1-only unlock/MBR Done, exact Core tokens, binary PIN, no auth/Send retry or Admin1 fallback.");
    puts("PASS: aligned/wiped buffers, bounded receive polling, method denial/session/transport errors and cleanup.");
}

int main() {
    TestNvram();
    TestOpal();
    assert(Outstanding == 0);
    return 0;
}
