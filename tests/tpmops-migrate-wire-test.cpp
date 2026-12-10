/* PCR-only C++ tests. All TPM responses are mocked; no hardware is opened. */
#include "../MyPkg/Application/TPM/TpmOps-Migrate.h"
extern "C" {
#include <IndustryStandard/Tpm20.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiBootServicesTableLib.h>
}
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>

static EFI_BOOT_SERVICES Services = {};
EFI_BOOT_SERVICES *gBS = &Services;
static unsigned Mode, Calls, Stalls;
static UINT32 SelectedPcr;
static UINT8 Fuzz[4096];

VOID *EFIAPI ZeroMem(VOID *Data, UINTN Size) { return memset(Data, 0, Size); }
VOID *EFIAPI CopyMem(VOID *To, CONST VOID *From, UINTN Size) { return memcpy(To, From, Size); }
INTN EFIAPI CompareMem(CONST VOID *Left, CONST VOID *Right, UINTN Size) { return memcmp(Left, Right, Size); }
static UINT32 Read32(CONST UINT8 *Data) {
    return ((UINT32)Data[0] << 24) | ((UINT32)Data[1] << 16) | ((UINT32)Data[2] << 8) | Data[3];
}
static VOID Write32(UINT8 *Data, UINT32 Value) {
    Data[0] = (UINT8)(Value >> 24); Data[1] = (UINT8)(Value >> 16);
    Data[2] = (UINT8)(Value >> 8); Data[3] = (UINT8)Value;
}
static EFI_STATUS EFIAPI Stall(UINTN Delay) {
    assert(Delay == 100000); Stalls++; return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI Capability(EFI_TCG2_PROTOCOL *, EFI_TCG2_BOOT_SERVICE_CAPABILITY *Cap) {
    Cap->TPMPresentFlag = TRUE;
    Cap->MaxCommandSize = Cap->MaxResponseSize = 4096;
    Cap->ActivePcrBanks = EFI_TCG2_BOOT_HASH_ALG_SHA256;
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI Submit(
    EFI_TCG2_PROTOCOL *, UINT32 Size, UINT8 *Command, UINT32 Capacity, UINT8 *Response
) {
    UINT32 Code = Read32(Command + 6);
    Calls++;
    assert(Read32(Command + 2) == Size && Capacity == 4096);
    if (Mode == 0) { return EFI_TIMEOUT; }
    memset(Response, 0, Capacity);
    Response[0] = 0x80; Response[1] = 1; Write32(Response + 2, 10);
    if (Code == TPM_CC_FlushContext) {
        assert(Read32(Command + 10) == 0x03000001); return EFI_SUCCESS;
    }
    if (Mode == 2) { Write32(Response + 6, 0x98E); return EFI_SUCCESS; }
    if (Mode == 3) { Write32(Response + 6, TPM_RC_RETRY); return EFI_SUCCESS; }
    if (Mode == 7) { memcpy(Response, Fuzz, Capacity); return EFI_SUCCESS; }
    if (Code == TPM_CC_GetRandom) {
        Write32(Response + 2, Mode == 1 ? 12 : 44);
        if (Mode != 1) { Response[11] = 32; memset(Response + 12, 0xAA, 32); }
    } else if (Code == TPM_CC_StartAuthSession) {
        assert(Size == 59 && Command[54] == TPM_SE_TRIAL);
        Write32(Response + 2, Mode == 8 ? 47 : 48);
        Write32(Response + 10, 0x03000001); Response[15] = 32;
    } else if (Code == TPM_CC_PolicyPCR) {
        assert(Size == 26 && Command[14] == 0 && Command[15] == 0);
        assert(Read32(Command + 16) == 1 && Command[20] == 0 && Command[21] == 0x0B && Command[22] == 3);
        for (UINT32 Index = 0; Index < 3; Index++) {
            assert(Command[23 + Index] == (Index == SelectedPcr / 8 ? (1U << (SelectedPcr % 8)) : 0));
        }
        if (Mode == 4) { Write32(Response + 6, TPM_RC_VALUE); }
    } else if (Code == TPM_CC_PolicyCommandCode) {
        assert(Read32(Command + 14) == TPM_CC_Unseal);
        if (Mode == 5) { Write32(Response + 6, TPM_RC_VALUE); }
    } else if (Code == TPM_CC_PolicyGetDigest) {
        Write32(Response + 2, Mode == 6 ? 43 : 44);
        Response[11] = Mode == 6 ? 31 : 32;
    } else {
        assert(Code == TPM_CC_CreatePrimary && Mode == 9);
        Write32(Response + 6, TPM_RC_VALUE);
    }
    return EFI_SUCCESS;
}

int main() {
    EFI_TCG2_PROTOCOL Protocol = {};
    Protocol.GetCapability = Capability; Protocol.SubmitCommand = Submit; Services.Stall = Stall;
    TCG2TPMProtoMigrate Tpm; // Reuse the same instance through all failure paths.
    TPM_MIGRATE_BLOB Blob = {}, Decoded = {};
    UINT8 Secret[8] = {}, Record[TPM_MIGRATE_BLOB_MAX], Copy[TPM_MIGRATE_BLOB_MAX];
    UINT32 Rc;
    UINTN Size, Needed;
    Blob.NameSize = 36; Blob.ParentName[1] = 34; Blob.ParentName[3] = 0x0B;
    Blob.PublicSize = 48; Blob.Public[1] = 46; Blob.Public[3] = 8; Blob.Public[5] = 0x0B;
    Blob.Public[9] = 0x12; Blob.Public[11] = 32; Blob.Public[45] = 0x10;
    memset(Blob.Public + 12, 0x42, 32);
    Blob.PrivateSize = 18; Blob.Private[1] = 16;
    for (UINT32 Pcr : {0U, 7U, 8U, 23U}) {
        Blob.PcrIndex = Pcr; Size = sizeof(Record);
        assert(Tpm.Encode(&Blob, Record, &Size) == EFI_SUCCESS);
        Needed = Size;
        assert(memcmp(Record, "TPMWRAP3", 8) == 0 && Record[8] == 3 && Record[36] == Pcr);
        assert(Tpm.Decode(Record, Size, &Decoded) == EFI_SUCCESS);
        assert(Decoded.PcrIndex == Pcr && memcmp(Decoded.Public, Blob.Public, 48) == 0);
        UINTN OutputSize = sizeof(Secret);
        assert(Tpm.Unwrap(&Protocol, &Blob, (Pcr + 1) % 24, Secret, &OutputSize, &Rc) == EFI_INVALID_PARAMETER);
        assert(Calls == 0);
    }
    // Legacy v2 is explicitly PCR0; password v1 is never accepted.
    memcpy(Copy, Record, Needed); Copy[7] = '2'; Copy[8] = 2; Copy[36] = 0;
    assert(Tpm.Decode(Copy, Needed, &Decoded) == EFI_SUCCESS && Decoded.PcrIndex == 0);
    Copy[7] = '1'; Copy[8] = 1; Copy[16] = 1;
    assert(Tpm.Decode(Copy, Needed, &Decoded) == EFI_COMPROMISED_DATA);
    Blob.PcrIndex = 24; Size = sizeof(Record);
    assert(Tpm.Encode(&Blob, Record, &Size) == EFI_INVALID_PARAMETER);
    assert(Tpm.Wrap(&Protocol, Secret, sizeof(Secret), 24, &Decoded, &Rc) == EFI_INVALID_PARAMETER && Calls == 0);
    Blob.PcrIndex = 0; Blob.Public[9] |= 0x40;
    assert(Tpm.Encode(&Blob, Record, &Size) == EFI_INVALID_PARAMETER); // userWithAuth bypass forbidden
    Blob.Public[9] = 0x12; Size = sizeof(Record);
    assert(Tpm.Encode(&Blob, Record, &Size) == EFI_SUCCESS); Needed = Size;

    for (SelectedPcr = 0; SelectedPcr < 24; SelectedPcr++) {
        for (Mode = 0; Mode < 10; Mode++) {
            if (Mode == 7) { continue; }
            Calls = Stalls = 0;
            EFI_STATUS Status = Tpm.Wrap(&Protocol, Secret, sizeof(Secret), SelectedPcr, &Decoded, &Rc);
            assert(EFI_ERROR(Status));
            if (Mode == 3) { assert(Calls == 50 && Stalls == 49 && Status == EFI_NOT_READY); }
            else { assert(Stalls == 0); }
            if (Mode == 0) { assert(Calls == 1 && Status == EFI_TIMEOUT); }
            if (Mode == 1 || Mode == 2) { assert(Calls == 1); }
            if (Mode == 4) { assert(Calls == 4); }
            if (Mode == 5) { assert(Calls == 5); }
            if (Mode == 6) { assert(Calls == 6); }
            if (Mode == 8) { assert(Calls == 3); }
            if (Mode == 9) { assert(Calls == 7); }
            assert(Decoded.PublicSize == 0);
        }
    }
    UINT32 Seed = 12345;
    Mode = 7;
    for (UINTN Test = 0; Test < 10000; Test++) {
        for (UINTN Index = 0; Index < sizeof(Copy); Index++) {
            Seed = Seed * 1664525U + 1013904223U; Copy[Index] = (UINT8)(Seed >> 24);
        }
        if (Test & 1) { memcpy(Copy, Record, 40); }
        (void)Tpm.Decode(Copy, Test % sizeof(Copy), &Decoded);
        for (UINTN Index = 0; Index < sizeof(Fuzz); Index++) {
            Seed = Seed * 1664525U + 1013904223U; Fuzz[Index] = (UINT8)(Seed >> 24);
        }
        if (Test & 1) {
            Fuzz[0] = 0x80; Fuzz[1] = 1;
            Write32(Fuzz + 2, 10 + Test % 4087); Write32(Fuzz + 6, 0);
        }
        assert(EFI_ERROR(Tpm.Wrap(&Protocol, Secret, sizeof(Secret), 0, &Decoded, &Rc)));
    }
    puts("PASS: PCR-only v3 codec, v2 PCR0 import, v1 rejection, index mismatch/bounds, no password bypass.");
    puts("PASS: all 24 PCR selection bitmaps, failure cleanup/retries, reused instance and 20000 fuzz cases under sanitizers.");
    return 0;
}
