/* Pure mocks + real EDK Core token builders/parsers. No firmware/disk I/O. */
#include "../MyPkg/Application/NVRAM/UEFINvram.h"
#include "../MyPkg/Application/NVMe/TCGSecurity.h"
#include "../MyPkg/Application/NVMe/NVMeSecurity.h"
extern "C" {
#include <IndustryStandard/Nvme.h>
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
static UINT8 Stored[UEFINvram::MaximumSize] = {};
static UINTN StoredSize;
static UINT32 StoredAttributes;
static unsigned Gets, Writes, Deletes, NvFault, GrowthReads;
static BOOLEAN Exists;
static EFI_STATUS EFIAPI GetVariable(
    CHAR16 *Name, EFI_GUID *Guid, UINT32 *Attributes, UINTN *Size, VOID *Data
) {
    assert(Name == VariableName && memcmp(Guid, &Vendor, sizeof(Vendor)) == 0); Gets++;
    if (NvFault == 8) { return EFI_DEVICE_ERROR; }
    if (!Exists) { return EFI_NOT_FOUND; }
    *Attributes = StoredAttributes;
    if (Data == NULL) {
        if (NvFault == 11) { *Size = 65536; return EFI_BUFFER_TOO_SMALL; }
        if (NvFault == 12) { *Size = 0; return EFI_BUFFER_TOO_SMALL; }
        if (NvFault == 13) { *Size = 0; return EFI_SUCCESS; }
        *Size = NvFault == 1 ? 65537 : StoredSize;
        return NvFault == 2 ? EFI_WARN_UNKNOWN_GLYPH : EFI_BUFFER_TOO_SMALL;
    }
    if (NvFault == 11) { assert(*Size == 65536); memset(Data, 0xA5, *Size); return EFI_SUCCESS; }
    if (NvFault == 14) { return EFI_NOT_FOUND; }
    if (NvFault == 15 && GrowthReads++ == 0) { *Size += 1; return EFI_BUFFER_TOO_SMALL; }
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
    if (NvFault == 7) { return EFI_WARN_UNKNOWN_GLYPH; }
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
    UEFINvram Nv(VariableName, Vendor);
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
    UEFINvram RtNv(VariableName, Vendor, 7, &Runtime);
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
    NvFault = 11;
    assert(Nv.Read(&ReadData, &Size, &Attributes) == EFI_SUCCESS && Size == UEFINvram::MaximumSize);
    assert(ReadData[0] == 0xA5 && ReadData[Size - 1] == 0xA5);
    FreePool(ReadData);
    const unsigned ReadFaults[] = { 8, 12, 13, 14 };
    for (unsigned Fault : ReadFaults) {
        NvFault = Fault;
        assert(EFI_ERROR(Nv.Read(&ReadData, &Size, &Attributes)));
        assert(ReadData == NULL && Size == 0 && Attributes == 0 && Outstanding == 0);
    }
    NvFault = 15; GrowthReads = 0;
    assert(Nv.Read(&ReadData, &Size, &Attributes) == EFI_SUCCESS && GrowthReads == 2);
    assert(Size == sizeof(Payload) && memcmp(ReadData, Payload, Size) == 0);
    FreePool(ReadData);
    NvFault = 0;
    UINTN BeforeGets = Gets;
    ReadData = (UINT8 *)1; Size = 123; Attributes = 123;
    assert(Nv.Read(NULL, &Size, &Attributes) == EFI_INVALID_PARAMETER && Size == 0 && Attributes == 0);
    assert(Nv.Read(&ReadData, NULL, &Attributes) == EFI_INVALID_PARAMETER && ReadData == NULL);
    UEFINvram InvalidAttributes(VariableName, Vendor, EFI_VARIABLE_APPEND_WRITE);
    assert(InvalidAttributes.Write(Payload, sizeof(Payload)) == EFI_INVALID_PARAMETER && Gets == BeforeGets);
    assert(Nv.Write(Payload, UEFINvram::MaximumSize + 1) == EFI_INVALID_PARAMETER && Gets == BeforeGets);
    NvFault = 7;
    unsigned BeforeWrites = Writes, BeforeDeletes = Deletes;
    assert(Nv.Write(Payload, sizeof(Payload), TRUE) == EFI_DEVICE_ERROR && Writes == BeforeWrites);
    assert(Nv.Delete() == EFI_DEVICE_ERROR && Deletes == BeforeDeletes);
    // 已有变量为空或超过读取上限，不妨碍属性匹配后的覆盖与删除。
    const unsigned ExistingSizeCases[] = { 1, 13 };
    for (unsigned Fault : ExistingSizeCases) {
        NvFault = 0;
        Exists = TRUE; StoredAttributes = 3;
        NvFault = Fault;
        assert(Nv.Write(Payload, sizeof(Payload)) == EFI_ALREADY_STARTED);
        StoredAttributes = 7;
        assert(Nv.Write(Payload, sizeof(Payload), TRUE) == EFI_ACCESS_DENIED);
        assert(Nv.Delete() == EFI_ACCESS_DENIED);
        assert(Writes == BeforeWrites && Deletes == BeforeDeletes);
        StoredAttributes = 3;
        assert(Nv.Write(Payload, sizeof(Payload), TRUE) == EFI_SUCCESS && Writes == ++BeforeWrites);
        assert(Nv.Delete() == EFI_SUCCESS && Deletes == ++BeforeDeletes);
    }
    NvFault = 0;
    UINT8 *Large = (UINT8 *)AllocatePool(UEFINvram::MaximumSize);
    memset(Large, 0x5A, UEFINvram::MaximumSize);
    assert(Nv.Write(Large, UEFINvram::MaximumSize, TRUE) == EFI_SUCCESS);
    assert(Nv.Read(&ReadData, &Size, &Attributes) == EFI_SUCCESS && Size == UEFINvram::MaximumSize);
    assert(memcmp(ReadData, Large, Size) == 0);
    FreePool(ReadData); FreePool(Large);
    assert(Nv.Delete() == EFI_SUCCESS);
    puts("PASS: NVRAM binary read/write/delete, scoped Name/GUID, overwrite/attribute guards, growth limits and allocation failures.");
    puts("PASS: NVRAM 64 KiB boundary, partial-output cleanup, growth recovery, malformed lengths and mutation warnings.");
}

static void TestNvramCommand() {
    NVRAMCommand Commands(&Runtime);
    UINT8 Payload[] = { 0, 2, 0xFF, 0 }, Buffer[4] = {};
    unsigned BeforeGets = Gets, BeforeWrites = Writes, BeforeDeletes = Deletes;
    UINTN Size = 0; UINT32 Attributes = 123;
    assert(Commands.GetVariable(NULL, Vendor, &Attributes, &Size, NULL) == EFI_INVALID_PARAMETER);
    assert(Attributes == 0 && Size == 0);
    assert(Commands.SetVariable(VariableName, Vendor, 3, 0, Payload) == EFI_INVALID_PARAMETER);
    assert(Commands.SetVariable(VariableName, Vendor, 3, 4, NULL) == EFI_INVALID_PARAMETER);
    assert(Commands.DeleteVariable(NULL, Vendor) == EFI_INVALID_PARAMETER);
    assert(Gets == BeforeGets && Writes == BeforeWrites && Deletes == BeforeDeletes);
    // 此 mock 原样接受属性，用于验证底层转发，不代表固件接受这些属性。
    assert(Commands.SetVariable(VariableName, Vendor, 0, sizeof(Payload), Payload) == EFI_SUCCESS);
    assert(StoredAttributes == 0 && Writes == BeforeWrites + 1);
    assert(Commands.SetVariable(VariableName, Vendor, EFI_VARIABLE_NON_VOLATILE,
        sizeof(Payload), Payload) == EFI_SUCCESS);
    assert(StoredAttributes == EFI_VARIABLE_NON_VOLATILE && Writes == BeforeWrites + 2);
    assert(Commands.SetVariable(VariableName, Vendor, 3, sizeof(Payload), Payload) == EFI_SUCCESS);
    assert(Writes == BeforeWrites + 3 && Deletes == BeforeDeletes);
    assert(Commands.GetVariable(VariableName, Vendor, &Attributes, &Size, NULL) == EFI_BUFFER_TOO_SMALL);
    assert(Size == sizeof(Payload) && Attributes == 3);
    Size = 2;
    assert(Commands.GetVariable(VariableName, Vendor, &Attributes, &Size, Buffer) == EFI_BUFFER_TOO_SMALL);
    assert(Size == sizeof(Payload));
    assert(Commands.GetVariable(VariableName, Vendor, NULL, &Size, Buffer) == EFI_SUCCESS);
    assert(Size == sizeof(Payload) && memcmp(Buffer, Payload, sizeof(Payload)) == 0);
    assert(Commands.DeleteVariable(VariableName, Vendor) == EFI_SUCCESS && Deletes == BeforeDeletes + 1);
    Size = 0; Attributes = 123;
    assert(Commands.GetVariable(VariableName, Vendor, &Attributes, &Size, NULL) == EFI_NOT_FOUND);
    assert(Size == 0 && Attributes == 0);
    EFI_RUNTIME_SERVICES MissingRuntime = {};
    NVRAMCommand Missing(&MissingRuntime);
    UEFINvram MissingVariable(VariableName, Vendor, 3, &MissingRuntime);
    UINT8 *ReadData = (UINT8 *)1;
    assert(MissingVariable.Read(&ReadData, &Size, &Attributes) == EFI_UNSUPPORTED);
    assert(ReadData == NULL && Size == 0 && Attributes == 0);
    assert(Missing.SetVariable(VariableName, Vendor, 3, sizeof(Payload), Payload) == EFI_UNSUPPORTED);
    assert(Missing.DeleteVariable(VariableName, Vendor) == EFI_UNSUPPORTED);
    puts("PASS: NVRAMCommand caller-buffer semantics, explicit delete, optional attributes and unavailable services.");
}

// ---------- User1-only OPAL mocks ----------
static EFI_STORAGE_SECURITY_COMMAND_PROTOCOL Sscp = {};
static UINT8 Pin[32] = { 0, 1, 0xFF }; // embedded NUL, no text conversion
static unsigned Starts, Ends, Unlocks, Sends, Receives, Stalls;
static unsigned OpalFault, Busy;
static UINT32 ExpectedMediaId = 7;
static BOOLEAN GetRequest, RangeLocked, MbrDone;
static UINT32 GetFirstColumn;
static unsigned UnlockReadbackFault;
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
    assert(Session->MediaId == ExpectedMediaId && Session->OpalBaseComId == 0x1001);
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
    if (OpalFault != 3 && OpalFault != 10) { RangeLocked = FALSE; }
    return TcgResultSuccess;
}
static EFI_STATUS EFIAPI Send(
    EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *, UINT32 MediaId, UINT64 Timeout,
    UINT8 Protocol, UINT16 Specific, UINTN Size, VOID *Buffer
) {
    assert(MediaId == ExpectedMediaId && Timeout == 50000000 && Protocol == 1 && Specific == SwapBytes16(0x1001));
    assert(Size == 512 && (UINTN)Buffer % 8192 == 0); Sends++;
    if (OpalFault == 4) { return EFI_TIMEOUT; }
    TCG_PARSE_STRUCT Parse; TCG_UID Row, Method; UINT32 Column; BOOLEAN Done;
    TC(TcgInitTcgParseStruct(&Parse, Buffer, (UINT32)Size));
    TC(TcgGetNextCall(&Parse)); TC(TcgGetNextTcgUid(&Parse, &Row)); TC(TcgGetNextTcgUid(&Parse, &Method));
    GetRequest = Method == TCG_UID_METHOD_GET;
    if (GetRequest) {
        assert(Row == OPAL_LOCKING_SP_LOCKING_GLOBALRANGE);
        TC(TcgGetNextStartList(&Parse)); TC(TcgGetNextStartList(&Parse));
        TC(TcgGetNextStartName(&Parse)); TC(TcgGetNextUINT32(&Parse, &Column));
        assert(Column == TCG_CELL_BLOCK_START_COLUMN_NAME);
        TC(TcgGetNextUINT32(&Parse, &Column)); assert(Column == 5 || Column == 7);
        GetFirstColumn = Column;
        TC(TcgGetNextEndName(&Parse)); TC(TcgGetNextStartName(&Parse));
        TC(TcgGetNextUINT32(&Parse, &Column)); assert(Column == TCG_CELL_BLOCK_END_COLUMN_NAME);
        TC(TcgGetNextUINT32(&Parse, &Column)); assert(Column == 8);
        TC(TcgGetNextEndName(&Parse)); TC(TcgGetNextEndList(&Parse));
        TC(TcgGetNextEndList(&Parse)); TC(TcgGetNextEndOfData(&Parse));
        return EFI_SUCCESS;
    }
    assert(Row == TCG_TO_UID(0, 0, 8, 3, 0, 0, 0, 1) && Method == TCG_UID_METHOD_SET);
    TC(TcgGetNextStartList(&Parse)); TC(TcgGetNextStartName(&Parse));
    TC(TcgGetNextUINT32(&Parse, &Column)); assert(Column == 1); // Values
    TC(TcgGetNextStartList(&Parse)); TC(TcgGetNextStartName(&Parse));
    TC(TcgGetNextUINT32(&Parse, &Column)); assert(Column == 2); // ONLY Done, not Enable
    TC(TcgGetNextBOOLEAN(&Parse, &Done)); assert(Done);
    TC(TcgGetNextEndName(&Parse)); TC(TcgGetNextEndList(&Parse)); TC(TcgGetNextEndName(&Parse));
    TC(TcgGetNextEndList(&Parse)); TC(TcgGetNextEndOfData(&Parse)); // no other writes
    if (OpalFault != 7 && OpalFault != 11) { MbrDone = TRUE; }
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI Receive(
    EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *, UINT32 MediaId, UINT64 Timeout,
    UINT8 Protocol, UINT16 Specific, UINTN Capacity, VOID *Buffer, UINTN *Actual
) {
    assert(MediaId == ExpectedMediaId && Timeout == 50000000 && Protocol == 1 && Specific == SwapBytes16(0x1001));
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
    TC(TcgAddStartList(&Create));
    if (GetRequest) {
        TC(TcgAddStartList(&Create));
        unsigned First = OpalFault == 12 ? 7 : GetFirstColumn;
        unsigned Count = OpalFault == 13 ? 0 : (OpalFault == 14 ? 1 : 9 - First);
        for (unsigned Index = 0; Index < Count; Index++) {
            TC(TcgAddStartName(&Create));
            TC(TcgAddUINT8(&Create, OpalFault == 8 ? (UINT8)First :
                          (OpalFault == 15 ? 9 : (UINT8)(8 - Index)))); // reorder / duplicate
            TC(TcgAddUINT8(&Create, OpalFault == 9 ? 2 : (Index < 2 ? RangeLocked : TRUE)));
            TC(TcgAddEndName(&Create));
        }
        TC(TcgAddEndList(&Create));
    }
    TC(TcgAddEndList(&Create)); TC(TcgAddEndOfData(&Create));
    TC(TcgAddStartList(&Create));
    TC(TcgAddUINT8(&Create, OpalFault == 7 ? TCG_METHOD_STATUS_CODE_NOT_AUTHORIZED : 0));
    TC(TcgAddUINT8(&Create, 0)); TC(TcgAddUINT8(&Create, 0)); TC(TcgAddEndList(&Create));
    TC(TcgEndSubPacket(&Create)); TC(TcgEndPacket(&Create)); TC(TcgEndComPacket(&Create, &Size));
    *Actual = Size; return EFI_SUCCESS;
}
static void ResetOpal(unsigned Fault = 0) {
    assert(Outstanding == 0); Starts = Ends = Unlocks = Sends = Receives = Stalls = Busy = 0;
    OpalFault = Fault; FailAllocateAt = 0;
    GetRequest = RangeLocked = MbrDone = FALSE;
    GetFirstColumn = 0;
    UnlockReadbackFault = 0;
}
static void TestOpal() {
    Sscp.SendData = Send; Sscp.ReceiveData = Receive; Boot.Stall = Stall;
    TCGSecurity Opal(&Sscp, 7, 0x1001, 8192);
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
    TCGSecurity BadAlignment(&Sscp, 7, 0x1001, 3);
    assert(BadAlignment.UnlockUser1(Pin, 32) == EFI_UNSUPPORTED && Starts == 0);
    ResetOpal(); RangeLocked = TRUE;
    TCG_SECURITY_GLOBAL_RANGE Range = {};
    assert(Opal.ReadGlobalRangeUser1(Pin, 32, &Range) == EFI_SUCCESS);
    assert(Range.ReadLockEnabled && Range.WriteLockEnabled && Range.ReadLocked && Range.WriteLocked);
    assert(Starts == 1 && Ends == 1 && Unlocks == 0 && Sends == 1);
    ResetOpal(); RangeLocked = TRUE;
    assert(Opal.UnlockAndVerifyUser1(Pin, 32) == EFI_SUCCESS);
    assert(Starts == 1 && Ends == 1 && Unlocks == 1 && Sends == 1 && !RangeLocked &&
           GetFirstColumn == 7);
    const unsigned GetFaults[] = { 2, 7, 8, 9, 12, 13, 14, 15 };
    for (unsigned Fault : GetFaults) {
        ResetOpal(Fault); memset(&Range, 0xFF, sizeof(Range));
        assert(EFI_ERROR(Opal.ReadGlobalRangeUser1(Pin, 32, &Range)));
        assert(!Range.ReadLockEnabled && !Range.WriteLockEnabled && !Range.ReadLocked && !Range.WriteLocked);
        assert(Starts == 1 && Ends == 1);
    }
    ResetOpal(10); RangeLocked = TRUE;
    assert(Opal.UnlockAndVerifyUser1(Pin, 32) == EFI_DEVICE_ERROR && Starts == 1 && Ends == 1);
    ResetOpal(12); RangeLocked = TRUE; // 设备只返回 Locked 两列，解锁验证不依赖使能列。
    assert(Opal.UnlockAndVerifyUser1(Pin, 32) == EFI_SUCCESS);
    assert(Starts == 1 && Ends == 1 && Unlocks == 1 && GetFirstColumn == 7);
    const unsigned UnlockGetFaults[] = { 7, 8, 9, 13, 14, 15 };
    for (unsigned Fault : UnlockGetFaults) {
        ResetOpal(Fault); RangeLocked = TRUE;
        assert(EFI_ERROR(Opal.UnlockAndVerifyUser1(Pin, 32)));
        assert(Starts == 1 && Ends == 1 && Unlocks == 1 && Sends == 1);
    }
    puts("PASS: unlock read-back requests only columns 7/8; sparse full reads, empty/missing/duplicate/invalid columns fail closed.");
    puts("PASS: User1-only unlock/MBR Done, exact Core tokens, binary PIN, no auth/Send retry or Admin1 fallback.");
    puts("PASS: aligned/wiped buffers, bounded receive polling, method denial/session/transport errors and cleanup.");
}

// ---------- NVMe transport/Discovery mock: never opens a physical device ----------
static unsigned NvmeFault, NvmeCalls, DiscoveryCalls;
static UINT16 SscCode = TCG_FEATURE_OPAL_SSC_V2_0_0;
static BOOLEAN LockingEnabled = TRUE;
static UINT8 DiscoveryBytes[4096];
static UINT32 DiscoveryLength;
static BOOLEAN AdvertiseAta = TRUE, AdvertiseSsc = TRUE;
static UINT8 AtaFlags = 0x3F, AtaMaximum = 1;
static unsigned AtaFault, ProtocolReads, AtaReads, AtaSends;
static unsigned AtaFreezes;
static UINT32 LastNvmeCdw10 = 0xFFFFFFFF;
static VOID PutBe32(UINT8 *To, UINT32 Value) {
    To[0] = (UINT8)(Value >> 24); To[1] = (UINT8)(Value >> 16);
    To[2] = (UINT8)(Value >> 8); To[3] = (UINT8)Value;
}
static UINT32 AddFeature(UINT8 *Buffer, UINT32 Offset, UINT16 Code, UINT8 Length) {
    Buffer[Offset] = (UINT8)(Code >> 8); Buffer[Offset + 1] = (UINT8)Code;
    Buffer[Offset + 2] = 0x10; Buffer[Offset + 3] = Length;
    return Offset + 4;
}
static VOID BuildDiscovery(VOID *Data) {
    UINT8 *Buffer = (UINT8 *)Data;
    UINT32 Offset = sizeof(TCG_LEVEL0_DISCOVERY_HEADER);
    UINT32 Body = AddFeature(Buffer, Offset, TCG_FEATURE_TPER, 12);
    Buffer[Body] = NvmeFault == 8 ? 0 : 1; Offset += 16;
    Body = AddFeature(Buffer, Offset, TCG_FEATURE_LOCKING, 12);
    Buffer[Body] = (UINT8)(BIT0 | (LockingEnabled ? BIT1 : 0) |
        (RangeLocked ? BIT2 : 0) | BIT4 | (MbrDone ? BIT5 : 0) | (NvmeFault == 9 ? BIT6 : 0));
    Offset += 16;
    Body = AddFeature(Buffer, Offset, SscCode, 16);
    Buffer[Body] = 0x10; Buffer[Body + 1] = 1;
    Buffer[Body + 2] = 0; Buffer[Body + 3] = NvmeFault == 7 ? 0 : 1;
    Offset += 20;
    if (NvmeFault == 10) { // duplicate supported SSC
        memcpy(Buffer + Offset, Buffer + Offset - 20, 20); Offset += 20;
    }
    if (NvmeFault == 11) { // multiple supported SSCs, prefer Opal over Pyrite
        Body = AddFeature(Buffer, Offset, TCG_FEATURE_PYRITE_SSC_V2_0_0, 16);
        Buffer[Body] = 0x20; Buffer[Body + 1] = 1; Buffer[Body + 3] = 1;
        Offset += 20;
    }
    PutBe32(Buffer, NvmeFault == 5 ? 8192 : Offset - 4);
    if (NvmeFault == 6) { Buffer[sizeof(TCG_LEVEL0_DISCOVERY_HEADER) + 3] = 255; }
}
static EFI_STATUS EFIAPI NvmePass(
    EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *, UINT32 Namespace,
    EFI_NVM_EXPRESS_PASS_THRU_COMMAND_PACKET *Packet, EFI_EVENT Event
) {
    NvmeCalls++;
    UINT32 PreviousCdw10 = LastNvmeCdw10;
    EFI_NVM_EXPRESS_COMMAND *Command = Packet->NvmeCmd;
    LastNvmeCdw10 = Command->Cdw10;
    assert(Namespace == 0 && Event == NULL && Packet->NvmeCmd->Nsid == 0);
    assert(Packet->QueueType == NVME_ADMIN_QUEUE && Packet->CommandTimeout == 50000000);
    assert((UINTN)Packet->TransferBuffer % 8192 == 0);
    if (NvmeFault == 1) { return EFI_TIMEOUT; }
    if (NvmeFault == 2) {
        NVME_CQ Cq = {}; Cq.Sc = 1;
        memcpy(Packet->NvmeCompletion, &Cq, sizeof(Cq)); return EFI_SUCCESS;
    }
    if (NvmeFault == 3) { Packet->TransferLength++; return EFI_SUCCESS; }
    if (NvmeFault == 12) { return EFI_WARN_UNKNOWN_GLYPH; }
    if (NvmeFault == 13) { Packet->TransferLength = 0; return EFI_SUCCESS; }
    if (Command->Cdw0.Opcode == NVME_ADMIN_IDENTIFY_CMD) {
        assert(Command->Cdw10 == 1 && Command->Flags == CDW10_VALID && Packet->TransferLength == 4096);
        UINT8 *Buffer = (UINT8 *)Packet->TransferBuffer;
        memset(Buffer + 4, ' ', 68);
        memcpy(Buffer + 4, "serial", 6); memcpy(Buffer + 24, "model", 5);
        memcpy(Buffer + 64, "fw", 2); Buffer[256] = 1;
        if (NvmeFault == 4) { Packet->TransferLength = 128; }
        return EFI_SUCCESS;
    }
    assert(Command->Flags == (CDW10_VALID | CDW11_VALID));
    assert(Command->Cdw11 == Packet->TransferLength);
    if (Command->Cdw10 == 0) {
        assert(Command->Cdw0.Opcode == NVME_ADMIN_SECURITY_RECEIVE_CMD && Packet->TransferLength == 512);
        ProtocolReads++;
        if (Unlocks != 0 && UnlockReadbackFault == 1) { return EFI_TIMEOUT; }
        UINT8 *Buffer = (UINT8 *)Packet->TransferBuffer;
        UINT8 Count = 0;
        if (AdvertiseSsc) { Buffer[8 + Count++] = 1; }
        if (AdvertiseAta) { Buffer[8 + Count++] = 0xEF; }
        Buffer[8 + Count++] = 0xAA; // unknown advertised protocols are harmless
        Buffer[7] = AtaFault == 2 ? 255 : Count;
        if (AtaFault == 2 || AtaFault == 10) { Buffer[6] = 0xFF; }
        if (AtaFault == 1) { Packet->TransferLength = 7; }
        return EFI_SUCCESS;
    }
    if (Command->Cdw10 == 0xEF000000) {
        assert(PreviousCdw10 == 0 && AdvertiseAta);
        assert(Command->Cdw0.Opcode == NVME_ADMIN_SECURITY_RECEIVE_CMD && Packet->TransferLength == 16);
        AtaReads++;
        if (AtaFault == 5 || (AtaFault == 9 && AtaSends != 0) ||
            (AtaFault == 14 && AtaFreezes != 0)) { return EFI_TIMEOUT; }
        UINT8 *Buffer = (UINT8 *)Packet->TransferBuffer;
        Buffer[1] = AtaFault == 4 ? 15 : 14;
        Buffer[2] = 0x12; Buffer[3] = 0x34; Buffer[4] = 0x56; Buffer[5] = 0x78;
        Buffer[6] = 0x9A; Buffer[7] = 0xBC; Buffer[8] = AtaMaximum; Buffer[9] = AtaFlags;
        if (AtaFault == 3) { Packet->TransferLength = 15; }
        return EFI_SUCCESS;
    }
    if (Command->Cdw10 == 0xEF000500) {
        assert(Command->Cdw0.Opcode == NVME_ADMIN_SECURITY_SEND_CMD);
        assert(Packet->TransferLength == 0 && Packet->TransferBuffer == NULL && Command->Cdw11 == 0);
        AtaFreezes++;
        if (AtaFault == 11) { return EFI_TIMEOUT; }
        if (AtaFault == 12) {
            NVME_CQ Cq = {}; Cq.Sc = 1;
            memcpy(Packet->NvmeCompletion, &Cq, sizeof(Cq)); return EFI_SUCCESS;
        }
        if (AtaFault != 13) { AtaFlags |= BIT3; }
        if (AtaFault == 15) { AtaFlags |= BIT2; }
        return EFI_SUCCESS;
    }
    if (Command->Cdw10 == 0xEF000200) {
        assert(Command->Cdw0.Opcode == NVME_ADMIN_SECURITY_SEND_CMD && Packet->TransferLength == 36);
        AtaSends++;
        const UINT8 *Buffer = (const UINT8 *)Packet->TransferBuffer;
        assert(Buffer[0] == 0);                    // Table 9: reserved byte
        assert((Buffer[1] & 0xFE) == 0);           // reserved bits7:1
        assert((Buffer[1] & BIT0) == 0);           // MSTRPW=0 selects User
        assert(Buffer[34] == 0 && Buffer[35] == 0); // reserved, NOT an identifier
        assert(memcmp(Buffer + 2, Pin, 32) == 0); // includes embedded NUL
        if (AtaFault == 6) { return EFI_TIMEOUT; }
        if (AtaFault == 7) {
            NVME_CQ Cq = {}; Cq.Sc = 1;
            memcpy(Packet->NvmeCompletion, &Cq, sizeof(Cq)); return EFI_SUCCESS;
        }
        if (AtaFault != 8) { AtaFlags &= (UINT8)~BIT2; }
        return EFI_SUCCESS;
    }
    assert((Command->Cdw10 >> 24) == 1);
    if (Command->Cdw10 == 0x01000100) {
        assert(PreviousCdw10 == 0 && AdvertiseSsc);
        assert(Command->Cdw0.Opcode == NVME_ADMIN_SECURITY_RECEIVE_CMD && Packet->TransferLength == 4096);
        DiscoveryCalls++;
        if (Unlocks != 0 && UnlockReadbackFault == 2) { return EFI_TIMEOUT; }
        if (NvmeFault == 14) {
            memcpy(Packet->TransferBuffer, DiscoveryBytes, DiscoveryLength);
            Packet->TransferLength = DiscoveryLength;
            return EFI_SUCCESS;
        }
        BuildDiscovery(Packet->TransferBuffer);
        if (Unlocks != 0 && UnlockReadbackFault == 3) { Packet->TransferLength = 20; }
        if (Unlocks != 0 && UnlockReadbackFault == 4) {
            // TPer 特征后为 Locking 特征；Set 后异常关闭 LockingEnabled。
            ((UINT8 *)Packet->TransferBuffer)[sizeof(TCG_LEVEL0_DISCOVERY_HEADER) + 16 + 4] &=
                (UINT8)~BIT1;
        }
        if (NvmeFault == 4) { Packet->TransferLength = 20; }
        return EFI_SUCCESS;
    }
    assert(Command->Cdw10 == 0x01100100); // real discovered ComID, not a fixed default
    if (Command->Cdw0.Opcode == NVME_ADMIN_SECURITY_SEND_CMD) {
        return Send(&Sscp, 0, Packet->CommandTimeout, 1, SwapBytes16(0x1001),
            Packet->TransferLength, Packet->TransferBuffer);
    }
    assert(Command->Cdw0.Opcode == NVME_ADMIN_SECURITY_RECEIVE_CMD);
    UINTN Actual;
    EFI_STATUS Status = Receive(&Sscp, 0, Packet->CommandTimeout, 1, SwapBytes16(0x1001),
        Packet->TransferLength, Packet->TransferBuffer, &Actual);
    Packet->TransferLength = (UINT32)Actual;
    return Status;
}
static void TestNvmeSsc() {
    ResetOpal(); ExpectedMediaId = 0;
    EFI_NVM_EXPRESS_PASS_THRU_MODE Mode = {};
    EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL Controller = {};
    Mode.IoAlign = 8192; Controller.Mode = &Mode; Controller.PassThru = NvmePass;
    NVMeCommand Commands(&Controller);
    NVMeSecurity Disk(Commands);
    assert(NvmeCalls == 0);
    NVME_IDENTITY Identity = {};
    NVME_TCG_DISCOVERY Discovery = {};
    TCG_SECURITY_GLOBAL_RANGE Range = {};
    assert(Commands.ReadIdentity(&Identity) == EFI_SUCCESS);
    assert(strcmp(Identity.Serial, "serial") == 0 && strcmp(Identity.Model, "model") == 0);
    assert(strcmp(Identity.Firmware, "fw") == 0 && Identity.SecuritySendReceiveSupported);
    const UINT16 Codes[] = { TCG_FEATURE_OPAL_SSC_V1_0_0, TCG_FEATURE_OPAL_SSC_V2_0_0,
        TCG_FEATURE_PYRITE_SSC, TCG_FEATURE_PYRITE_SSC_V2_0_0 };
    const NVME_TCG_SSC_KIND Kinds[] = { NVME_TCG_SSC_KIND::Opal1, NVME_TCG_SSC_KIND::Opal2,
        NVME_TCG_SSC_KIND::Pyrite1, NVME_TCG_SSC_KIND::Pyrite2 };
    for (unsigned Index = 0; Index < 4; Index++) {
        SscCode = Codes[Index];
        assert(Disk.ReadDiscovery(&Discovery) == EFI_SUCCESS && Discovery.Kind == Kinds[Index]);
        assert(Discovery.BaseComId == 0x1001 && Discovery.NumberOfComIds == 1 && Discovery.LockingFeature.LockingEnabled);
        assert(!Discovery.LockingFeature.Locked && Discovery.LockingFeature.MbrEnabled);
        assert(!Discovery.LockingFeature.MbrDone && Discovery.LockingFeature.MbrShadowSupported);
        assert(!Discovery.LockingFeature.MediaEncryption);
        assert(!Disk.HasTcgResult() && Starts == 0);
    }
    SscCode = TCG_FEATURE_OPAL_SSC_V2_0_0;
    NvmeFault = 11;
    assert(Disk.ReadDiscovery(&Discovery) == EFI_SUCCESS && Discovery.Kind == NVME_TCG_SSC_KIND::Opal2);
    NvmeFault = 0; RangeLocked = TRUE;
    assert(Disk.ReadDiscovery(&Discovery) == EFI_SUCCESS && Discovery.LockingFeature.Locked);
    assert(Disk.ReadGlobalRangeUser1(Pin, 32, &Range) == EFI_SUCCESS && Range.ReadLocked);
    assert(Disk.HasTcgResult() && Starts == 1 && Ends == 1);
    ResetOpal(); RangeLocked = TRUE; DiscoveryCalls = 0;
    assert(Disk.UnlockGlobalRangeUser1(Pin, 32) == EFI_SUCCESS);
    assert(Starts == 1 && Ends == 1 && Unlocks == 1 && !RangeLocked && !MbrDone);
    assert(DiscoveryCalls == 2 && Sends == 0 && Receives == 0 && GetFirstColumn == 0);
    assert(Disk.HasTcgResult() && Disk.GetLastTcgResult().MethodStatus == 0);
    ResetOpal(13); RangeLocked = TRUE; DiscoveryCalls = 0; // 若调用 Get，设备返回空列表。
    assert(Disk.UnlockGlobalRangeUser1(Pin, 32) == EFI_SUCCESS);
    assert(Starts == 1 && Ends == 1 && Unlocks == 1 && DiscoveryCalls == 2 && Sends == 0);
    for (unsigned Fault = 1; Fault <= 4; Fault++) {
        ResetOpal(); RangeLocked = TRUE; DiscoveryCalls = 0; UnlockReadbackFault = Fault;
        EFI_STATUS Status = Disk.UnlockGlobalRangeUser1(Pin, 32);
        assert(Status == (Fault <= 2 ? EFI_TIMEOUT :
                          Fault == 3 ? EFI_COMPROMISED_DATA : EFI_DEVICE_ERROR));
        assert(Starts == 1 && Ends == 1 && Unlocks == 1 && Sends == 0 && Outstanding == 0);
        assert(Disk.HasTcgResult() && Disk.GetLastTcgResult().MethodStatus == 0);
    }
    ResetOpal(10); RangeLocked = TRUE; DiscoveryCalls = 0;
    assert(Disk.UnlockGlobalRangeUser1(Pin, 32) == EFI_DEVICE_ERROR);
    assert(Unlocks == 1 && DiscoveryCalls == 2 && RangeLocked);
    for (unsigned Fault = 1; Fault <= 3; Fault++) {
        ResetOpal(Fault); RangeLocked = TRUE; DiscoveryCalls = 0;
        assert(EFI_ERROR(Disk.UnlockGlobalRangeUser1(Pin, 32)));
        assert(Starts == 1 && DiscoveryCalls == 1); // 认证/Set/EndSession 失败，不继续读回。
        assert(Unlocks == (Fault == 1 ? 0U : 1U));
        assert(Ends == (Fault == 1 ? 0U : 1U));
    }
    puts("PASS: User1 Set/EndSession then Discovery unlock verification; no Get, no retries, read-back failures preserved.");
    ResetOpal(); DiscoveryCalls = 0;
    assert(Disk.SetMbrDoneUser1(Pin, 32) == EFI_SUCCESS && MbrDone);
    assert(Starts == 1 && Ends == 1 && DiscoveryCalls == 2 && Disk.HasTcgResult());
    ResetOpal(7);
    assert(Disk.SetMbrDoneUser1(Pin, 32) == EFI_ACCESS_DENIED && Starts == 1 && Ends == 1);
    assert(Disk.GetLastTcgResult().MethodStatus == TCG_METHOD_STATUS_CODE_NOT_AUTHORIZED);
    ResetOpal(11);
    assert(Disk.SetMbrDoneUser1(Pin, 32) == EFI_DEVICE_ERROR && Starts == 1 && Ends == 1);
    ResetOpal(); LockingEnabled = FALSE;
    assert(Disk.UnlockGlobalRangeUser1(Pin, 32) == EFI_NOT_READY && Starts == 0 && !Disk.HasTcgResult());
    LockingEnabled = TRUE;
    for (unsigned Fault = 1; Fault <= 13; Fault++) {
        if (Fault == 11) { continue; }
        NvmeFault = Fault; memset(&Discovery, 0xFF, sizeof(Discovery));
        EFI_STATUS Status = Disk.ReadDiscovery(&Discovery);
        if (Fault == 9) { assert(Status == EFI_SUCCESS && !Discovery.LockingFeature.MbrShadowSupported); }
        else {
            assert(EFI_ERROR(Status) && Discovery.Kind == NVME_TCG_SSC_KIND::None && Discovery.BaseComId == 0);
        }
        assert(Starts == 0 && Outstanding == 0);
    }
    NvmeFault = 9;
    assert(Disk.SetMbrDoneUser1(Pin, 32) == EFI_UNSUPPORTED && Starts == 0);
    NvmeFault = 0; Mode.IoAlign = 3;
    unsigned Before = NvmeCalls;
    assert(Commands.ReadIdentity(&Identity) == EFI_UNSUPPORTED && NvmeCalls == Before);
    Mode.IoAlign = 8192;
    assert(Disk.UnlockGlobalRangeUser1(NULL, 32) == EFI_INVALID_PARAMETER && NvmeCalls == Before);
    assert(Disk.ReadGlobalRangeUser1(Pin, 32, NULL) == EFI_INVALID_PARAMETER && NvmeCalls == Before);
    FailAllocateAt = Allocations + 1;
    assert(Disk.ReadDiscovery(&Discovery) == EFI_OUT_OF_RESOURCES && Outstanding == 0);
    FailAllocateAt = 0;
    NVMeCommand Missing(NULL);
    assert(Missing.ReadIdentity(&Identity) == EFI_INVALID_PARAMETER);
    for (unsigned Fault = 1; Fault <= 4; Fault++) {
        NvmeFault = Fault; memset(&Identity, 0xFF, sizeof(Identity));
        assert(EFI_ERROR(Commands.ReadIdentity(&Identity)));
        assert(Identity.Serial[0] == 0 && Identity.Model[0] == 0 && Identity.Firmware[0] == 0);
    }
    NvmeFault = 0;
    UINT8 Baseline[4096] = {};
    BuildDiscovery(Baseline);
    UINT32 Seed = 0x53435354;
    auto Random = [&Seed]() {
        Seed = Seed * 1664525U + 1013904223U;
        return Seed;
    };
    for (unsigned Iteration = 0; Iteration < 5000; Iteration++) {
        memcpy(DiscoveryBytes, Baseline, sizeof(Baseline));
        unsigned Mutations = 1 + Random() % 6;
        for (unsigned Index = 0; Index < Mutations; Index++) {
            UINT32 Offset = Random() % 160;
            DiscoveryBytes[Offset] = (UINT8)(Random() >> 24);
        }
        DiscoveryLength = Iteration % 2 == 0 ? (UINT32)sizeof(Baseline) : Random() % 4097;
        NvmeFault = 14;
        EFI_STATUS Status = Disk.ReadDiscovery(&Discovery);
        if (Status == EFI_SUCCESS) {
            assert(Discovery.Kind != NVME_TCG_SSC_KIND::None && Discovery.BaseComId != 0);
            assert(Discovery.NumberOfComIds != 0 && Discovery.LockingFeature.LockingSupported);
        } else {
            NVME_TCG_DISCOVERY Empty = {};
            assert(memcmp(&Discovery, &Empty, sizeof(Empty)) == 0);
        }
        assert(Starts == 0 && Outstanding == 0 && !Disk.HasTcgResult());
    }
    NvmeFault = 0;
    ExpectedMediaId = 7;
    puts("PASS: NVMe Identify/Discovery, Opal1/2 Pyrite1/2 selection, dynamic ComID and CDW encoding.");
    puts("PASS: single-login Global Range verification, explicit MBR Done/read-back, no automatic protocol/authority fallback.");
    puts("PASS: malformed Discovery, CQ/transport/length/alignment/allocation failures; no physical I/O.");
    puts("PASS: 5,000 deterministic Discovery mutation/short-response cases under ASan/UBSan.");
}

static void TestNvmeProtocols() {
    ResetOpal(); NvmeFault = AtaFault = 0;
    EFI_NVM_EXPRESS_PASS_THRU_MODE Mode = {};
    EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL Controller = {};
    Mode.IoAlign = 8192; Controller.Mode = &Mode; Controller.PassThru = NvmePass;
    NVMeCommand Commands(&Controller);
    NVMeSecurity Disk(Commands);
    NVME_SECURITY_PROTOCOLS Protocols = {};
    NVME_TCG_DISCOVERY Discovery = {};
    NVME_ATA_SECURITY_STATUS Ata = {};
    for (unsigned Flags = 0; Flags < 4; Flags++) {
        AdvertiseSsc = (Flags & 1) != 0;
        AdvertiseAta = (Flags & 2) != 0;
        unsigned Before = ProtocolReads;
        assert(Disk.ReadSecurityProtocols(&Protocols) == EFI_SUCCESS && ProtocolReads == Before + 1);
        assert(Protocols.TcgSscSupported == AdvertiseSsc && Protocols.AtaSecuritySupported == AdvertiseAta);
        Before = DiscoveryCalls;
        EFI_STATUS Status = Disk.ReadDiscovery(&Discovery);
        if (AdvertiseSsc) {
            assert(Status == EFI_SUCCESS && DiscoveryCalls == Before + 1);
        } else {
            assert(Status == EFI_UNSUPPORTED && DiscoveryCalls == Before && Discovery.BaseComId == 0);
            assert(Disk.UnlockGlobalRangeUser1(Pin, 32) == EFI_UNSUPPORTED);
            assert(Disk.SetMbrDoneUser1(Pin, 32) == EFI_UNSUPPORTED);
            assert(DiscoveryCalls == Before);
        }
        Before = AtaReads;
        assert(Disk.ReadAtaSecurityStatus(&Ata) == EFI_SUCCESS);
        assert(Ata.ProtocolSupported == AdvertiseAta && AtaReads == Before + (AdvertiseAta ? 1U : 0U));
        assert(Starts == 0 && AtaSends == 0 && !Disk.HasTcgResult());
    }
    const unsigned Faults[] = { 1, 2, 10 };
    for (unsigned Fault : Faults) {
        AtaFault = Fault;
        memset(&Protocols, 0xFF, sizeof(Protocols));
        unsigned BeforeDiscovery = DiscoveryCalls, BeforeAta = AtaReads;
        assert(Disk.ReadSecurityProtocols(&Protocols) == EFI_COMPROMISED_DATA);
        assert(!Protocols.TcgSscSupported && !Protocols.AtaSecuritySupported);
        assert(Disk.ReadDiscovery(&Discovery) == EFI_COMPROMISED_DATA);
        assert(Disk.ReadAtaSecurityStatus(&Ata) == EFI_COMPROMISED_DATA);
        assert(DiscoveryCalls == BeforeDiscovery && AtaReads == BeforeAta && Starts == 0);
    }
    unsigned Before = NvmeCalls;
    assert(Disk.ReadSecurityProtocols(NULL) == EFI_INVALID_PARAMETER && NvmeCalls == Before);
    AtaFault = 0; AdvertiseSsc = AdvertiseAta = TRUE;
    puts("PASS: shared protocol 0x00 query gates 0x01/0xEF; four support combinations and malformed-list early stop.");
}

static void TestNvmeAta() {
    ResetOpal(); NvmeFault = 0;
    EFI_NVM_EXPRESS_PASS_THRU_MODE Mode = {};
    EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL Controller = {};
    Mode.IoAlign = 8192; Controller.Mode = &Mode; Controller.PassThru = NvmePass;
    NVMeCommand Commands(&Controller);
    NVMeSecurity Disk(Commands);
    NVME_ATA_SECURITY_STATUS Ata = {};
    unsigned BeforeDiscovery = DiscoveryCalls;
    AdvertiseSsc = FALSE; // ATA-only drives do not need a supported SSC.
    assert(Disk.ReadAtaSecurityStatus(&Ata) == EFI_SUCCESS);
    assert(Ata.ProtocolSupported && Ata.SecurityFeature.Supported && Ata.SecurityFeature.Enabled &&
        Ata.SecurityFeature.Locked && Ata.SecurityFeature.Frozen);
    assert(Ata.SecurityFeature.CountExpired && Ata.SecurityFeature.EnhancedEraseSupported &&
        Ata.SecurityFeature.MaximumSecurityLevel);
    assert(Ata.SecurityFeature.SecurityEraseTime == 0x1234 && Ata.SecurityFeature.EnhancedSecurityEraseTime == 0x5678);
    assert(Ata.SecurityFeature.MasterPasswordIdentifier == 0x9ABC);
    assert(Starts == 0 && AtaSends == 0 && DiscoveryCalls == BeforeDiscovery && !Disk.HasTcgResult());
    for (UINT8 Flags = 0; Flags < 64; Flags++) {
        AtaFlags = Flags; AtaMaximum = Flags & 1;
        assert(Disk.ReadAtaSecurityStatus(&Ata) == EFI_SUCCESS && Ata.ProtocolSupported);
        assert(Ata.SecurityFeature.Supported == ((Flags & BIT0) != 0));
        if (Ata.SecurityFeature.Supported) {
            assert(Ata.SecurityFeature.Enabled == ((Flags & BIT1) != 0) &&
                Ata.SecurityFeature.Locked == ((Flags & BIT2) != 0));
            assert(Ata.SecurityFeature.Frozen == ((Flags & BIT3) != 0) &&
                Ata.SecurityFeature.CountExpired == ((Flags & BIT4) != 0));
            assert(Ata.SecurityFeature.EnhancedEraseSupported == ((Flags & BIT5) != 0));
            assert(Ata.SecurityFeature.MaximumSecurityLevel == (AtaMaximum != 0));
        } else {
            assert(!Ata.SecurityFeature.Enabled && !Ata.SecurityFeature.Locked &&
                !Ata.SecurityFeature.Frozen && !Ata.SecurityFeature.CountExpired);
        }
    }
    AdvertiseAta = FALSE;
    unsigned BeforeReads = AtaReads;
    assert(Disk.ReadAtaSecurityStatus(&Ata) == EFI_SUCCESS && !Ata.ProtocolSupported && !Ata.SecurityFeature.Supported);
    assert(AtaReads == BeforeReads);
    assert(Disk.UnlockAtaUser(Pin, 32) == EFI_UNSUPPORTED && AtaSends == 0);
    AdvertiseAta = TRUE;
    const unsigned BadReads[] = { 1, 2, 3, 4, 5, 10 };
    for (unsigned Fault : BadReads) {
        AtaFault = Fault; memset(&Ata, 0xFF, sizeof(Ata));
        assert(EFI_ERROR(Disk.ReadAtaSecurityStatus(&Ata)));
        NVME_ATA_SECURITY_STATUS Empty = {};
        assert(memcmp(&Ata, &Empty, sizeof(Ata)) == 0 && !Disk.HasTcgResult());
        assert(AtaSends == 0 && Starts == 0 && Outstanding == 0);
    }
    AtaFault = 0; AtaFlags = BIT0 | BIT1 | BIT2;
    ProtocolReads = AtaReads = AtaSends = 0;
    assert(Disk.UnlockAtaUser(Pin, 32) == EFI_SUCCESS);
    assert(AtaSends == 1 && AtaReads == 2 && ProtocolReads == 2 && !(AtaFlags & BIT2));
    assert(Starts == 0 && DiscoveryCalls == BeforeDiscovery);
    AtaSends = 0;
    assert(Disk.UnlockAtaUser(Pin, 32) == EFI_ALREADY_STARTED && AtaSends == 0);
    AtaFlags = BIT0;
    assert(Disk.UnlockAtaUser(Pin, 32) == EFI_NOT_READY && AtaSends == 0);
    AtaFlags = 0;
    assert(Disk.UnlockAtaUser(Pin, 32) == EFI_UNSUPPORTED && AtaSends == 0);
    AtaFlags = BIT0 | BIT1 | BIT2 | BIT3;
    assert(Disk.UnlockAtaUser(Pin, 32) == EFI_ACCESS_DENIED && AtaSends == 0);
    AtaFlags = BIT0 | BIT1 | BIT2 | BIT4;
    assert(Disk.UnlockAtaUser(Pin, 32) == EFI_ACCESS_DENIED && AtaSends == 0);
    const unsigned BadUnlocks[] = { 6, 7, 8, 9 };
    for (unsigned Fault : BadUnlocks) {
        AtaFault = Fault; AtaFlags = BIT0 | BIT1 | BIT2; AtaSends = 0;
        assert(EFI_ERROR(Disk.UnlockAtaUser(Pin, 32)) && AtaSends == 1);
        assert(Starts == 0 && Outstanding == 0 && !Disk.HasTcgResult());
    }
    AtaFault = 0;
    unsigned Before = NvmeCalls;
    assert(Disk.UnlockAtaUser(NULL, 32) == EFI_INVALID_PARAMETER && NvmeCalls == Before);
    assert(Disk.UnlockAtaUser(Pin, 31) == EFI_INVALID_PARAMETER && NvmeCalls == Before);
    assert(Disk.ReadAtaSecurityStatus(NULL) == EFI_INVALID_PARAMETER && NvmeCalls == Before);
    AtaFlags = BIT0 | BIT1; AtaFreezes = 0;
    UINTN BeforeAllocations = Allocations;
    assert(Disk.FreezeAtaSecurity() == EFI_SUCCESS && AtaFreezes == 1 && (AtaFlags & BIT3));
    // 两次协议列表和状态查询分配缓冲区；无载荷发送自身不分配。
    assert(Allocations == BeforeAllocations + 4);
    assert(Disk.FreezeAtaSecurity() == EFI_SUCCESS && AtaFreezes == 1);
    AtaFlags = BIT0 | BIT1 | BIT2;
    assert(Disk.FreezeAtaSecurity() == EFI_ACCESS_DENIED && AtaFreezes == 1);
    AdvertiseAta = FALSE;
    assert(Disk.FreezeAtaSecurity() == EFI_UNSUPPORTED && AtaFreezes == 1);
    AdvertiseAta = TRUE;
    const unsigned BadFreezes[] = { 11, 12, 13, 14, 15 };
    for (unsigned Fault : BadFreezes) {
        AtaFault = Fault; AtaFlags = BIT0 | BIT1; AtaFreezes = 0;
        assert(EFI_ERROR(Disk.FreezeAtaSecurity()) && AtaFreezes == 1);
        assert(Outstanding == 0 && !Disk.HasTcgResult());
    }
    AtaFault = 0;
    AdvertiseSsc = TRUE;
    puts("PASS: ATA EF status, all 64 flag combinations, known absence vs errors, independent of SSC/Frozen.");
    puts("PASS: ATA User EF operation=2/36-byte packet, read-back, Frozen/limit guards and no send retries.");
    puts("PASS: ATA Freeze Lock operation=5/zero payload, Frozen read-back, preflight/errors and no retry.");
}

static void TestNvmeCommand() {
    ResetOpal(); NvmeFault = AtaFault = 0; AtaFlags = BIT0 | BIT1 | BIT2; AtaSends = 0;
    EFI_NVM_EXPRESS_PASS_THRU_MODE Mode = {};
    EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL Controller = {};
    Mode.IoAlign = 8192; Controller.Mode = &Mode; Controller.PassThru = NvmePass;
    unsigned Before = NvmeCalls;
    NVMeCommand Commands(&Controller);
    assert(NvmeCalls == Before && Commands.GetIoAlign() == 8192);
    UINT8 Buffer[4096] = {};
    UINT32 Actual = 99;
    assert(Commands.Command(NVME_ADMIN_IDENTIFY_CMD, 1, 0, CDW10_VALID,
        Buffer, sizeof(Buffer), NVMeCommand::DefaultTimeout, &Actual) == EFI_SUCCESS);
    assert(Actual == sizeof(Buffer));
    Before = NvmeCalls;
    assert(Commands.Command(0xFF, 0, 0, 0, Buffer, sizeof(Buffer),
        NVMeCommand::DefaultTimeout, &Actual) == EFI_UNSUPPORTED && Actual == 0);
    assert(Commands.Send(0xEF, 2, 36, NULL) == EFI_INVALID_PARAMETER);
    UINTN Received = 99;
    assert(Commands.Receive(0, 0, 65537, Buffer, &Received) == EFI_INVALID_PARAMETER && Received == 0);
    assert(NvmeCalls == Before);
    EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *SscpAdapter = Commands.GetSecurityCommandProtocol();
    assert(SscpAdapter->ReceiveData(SscpAdapter, 1, NVMeCommand::DefaultTimeout,
        0, 0, 512, Buffer, &Received) == EFI_INVALID_PARAMETER && Received == 0);
    assert(SscpAdapter->SendData(SscpAdapter, 1, NVMeCommand::DefaultTimeout,
        0xEF, SwapBytes16(2), 36, Buffer) == EFI_INVALID_PARAMETER && NvmeCalls == Before);
    assert(Commands.Receive(0, 0, 512, Buffer, &Received) == EFI_SUCCESS && Received == 512);
    UINT8 PasswordPacket[36] = {};
    memcpy(PasswordPacket + 2, Pin, sizeof(Pin));
    assert(Commands.Send(0xEF, 2, sizeof(PasswordPacket), PasswordPacket) == EFI_SUCCESS && AtaSends == 1);
    assert(SscpAdapter->SendData(SscpAdapter, 0, NVMeCommand::DefaultTimeout,
        0xEF, SwapBytes16(2), sizeof(PasswordPacket), PasswordPacket) == EFI_SUCCESS && AtaSends == 2);
    UINTN BeforeAllocations = Allocations; AtaFreezes = 0;
    assert(Commands.Send(0xEF, 5, 0, NULL) == EFI_SUCCESS && AtaFreezes == 1);
    assert(Allocations == BeforeAllocations);
    assert(SscpAdapter->SendData(SscpAdapter, 0, NVMeCommand::DefaultTimeout,
        0xEF, SwapBytes16(5), 0, NULL) == EFI_SUCCESS && AtaFreezes == 2);
    assert(Allocations == BeforeAllocations);
    Before = NvmeCalls;
    assert(Commands.Send(0xEF, 5, 0, Buffer) == EFI_INVALID_PARAMETER && NvmeCalls == Before);
    assert(Commands.Receive(0xEF, 0, 0, NULL, &Received) == EFI_INVALID_PARAMETER);
    assert(Commands.Command(NVME_ADMIN_IDENTIFY_CMD, 1, 0, CDW10_VALID,
        NULL, 0, NVMeCommand::DefaultTimeout, &Actual) == EFI_INVALID_PARAMETER);
    NvmeFault = 3;
    assert(Commands.Send(0xEF, 5, 0, NULL) == EFI_COMPROMISED_DATA && Allocations == BeforeAllocations);
    NvmeFault = 1;
    memset(Buffer, 0xFF, sizeof(Buffer)); Received = 99;
    assert(Commands.Receive(0, 0, sizeof(Buffer), Buffer, &Received) == EFI_TIMEOUT && Received == 0);
    for (UINT8 Byte : Buffer) { assert(Byte == 0); }
    NvmeFault = 0; Mode.IoAlign = 3; Before = NvmeCalls;
    assert(Commands.Receive(0, 0, 512, Buffer, &Received) == EFI_UNSUPPORTED && Received == 0);
    assert(NvmeCalls == Before && Outstanding == 0 && Starts == 0);
    puts("PASS: independent NVMeCommand, raw opcode/size guards, numeric vs SSCP byte order, no constructor I/O.");
}

int main() {
    TestNvram();
    TestNvramCommand();
    TestOpal();
    TestNvmeSsc();
    TestNvmeProtocols();
    TestNvmeAta();
    TestNvmeCommand();
    assert(Outstanding == 0);
    return 0;
}
