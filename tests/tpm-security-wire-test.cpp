// Pure mocks. No device, TPM protocol discovery, or host TPM access.
#include "../MyPkg/Application/TPM/TPMSecurity.h"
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
static unsigned Mode, Calls, Stalls, Events;
static UINT32 SelectedMask, SelectedIndex;
static UINT8 Fuzz[4096], ExtendDigest[32];
static BOOLEAN UseExpectedPolicy;
static UINT8 ExpectedPcrDigest[32];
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
    Cap->TPMPresentFlag = Mode != 20;
    Cap->MaxCommandSize = Cap->MaxResponseSize = Mode == 21 ? 128 : 4096;
    Cap->ActivePcrBanks = Mode == 19 ? 0 : EFI_TCG2_BOOT_HASH_ALG_SHA256;
    return Mode == 18 ? EFI_WARN_UNKNOWN_GLYPH : EFI_SUCCESS;
}
static EFI_STATUS EFIAPI HashLog(
    EFI_TCG2_PROTOCOL *, UINT64 Flags, EFI_PHYSICAL_ADDRESS Data, UINT64 Size, EFI_TCG2_EVENT *Event
) {
    Events++;
    assert(Flags == 0 && Data == (UINTN)ExtendDigest && Size == 32);
    assert(Event->Header.PCRIndex == 15 && Event->Header.EventType == EV_EFI_ACTION);
    assert(Event->Header.HeaderSize == sizeof(EFI_TCG2_EVENT_HEADER));
    assert(Event->Header.HeaderVersion == EFI_TCG2_EVENT_HEADER_VERSION);
    assert(Event->Size == OFFSET_OF(EFI_TCG2_EVENT, Event) + 3);
    assert(memcmp(Event->Event, "end", 3) == 0);
    return Mode == 22 ? EFI_VOLUME_FULL : Mode == 23 ? EFI_TIMEOUT : EFI_SUCCESS;
}
static EFI_STATUS EFIAPI Submit(
    EFI_TCG2_PROTOCOL *, UINT32 Size, UINT8 *Command, UINT32 Capacity, UINT8 *Response
) {
    UINT32 Code = Read32(Command + 6); Calls++;
    assert(Read32(Command + 2) == Size && Capacity == 4096);
    memset(Response, 0, Capacity);
    Response[0] = 0x80; Response[1] = 1; Write32(Response + 2, 10);
    if (Code == TPM_CC_PCR_Read || Code == TPM_CC_PCR_Extend) {
        if (Mode == 13) { return EFI_TIMEOUT; }
        if (Mode == 11 || Mode == 12 || Mode == 25 || Mode == 26) {
            Write32(Response + 6, Mode == 11 ? TPM_RC_VALUE : Mode == 25 ? TPM_RC_TESTING :
                Mode == 26 ? TPM_RC_YIELDED : TPM_RC_RETRY);
            return EFI_SUCCESS;
        }
        if (Code == TPM_CC_PCR_Read) {
            assert(Size == 20 && Read32(Command + 10) == 1 && Command[14] == 0 && Command[15] == 0x0B);
            assert(Command[16] == 3);
            for (UINTN Index = 0; Index < 3; Index++) {
                assert(Command[17 + Index] == (UINT8)(SelectedMask >> (Index * 8)));
            }
            Write32(Response + 2, 62); Write32(Response + 10, 7); Write32(Response + 14, 1);
            Response[19] = 0x0B; Response[20] = 3;
            memcpy(Response + 21, Command + 17, 3);
            Write32(Response + 24, 1); Response[29] = Mode == 15 ? 31 : 32;
            memset(Response + 30, 0x42, 32);
            if (Mode == 16) { Response[21] ^= 1; }
        } else {
            assert(Size == 65 && Command[1] == 2 && Read32(Command + 10) == SelectedIndex);
            assert(Read32(Command + 14) == 9 && Read32(Command + 18) == TPM_RS_PW);
            for (UINTN Index = 22; Index < 27; Index++) { assert(Command[Index] == 0); }
            assert(Read32(Command + 27) == 1 && Command[31] == 0 && Command[32] == 0x0B);
            assert(memcmp(Command + 33, ExtendDigest, 32) == 0);
            Response[1] = 2; Write32(Response + 2, 19);
            if (Mode == 15) { Write32(Response + 10, 1); }
            if (Mode == 16) { Response[18] = 1; }
        }
        if (Mode == 14) { Write32(Response + 2, 4097); }
        if (Mode == 17) { Response[0] = 0xFF; }
        return EFI_SUCCESS;
    }
    if (Code == TPM_CC_FlushContext) {
        assert(Read32(Command + 10) == 0x03000001); return EFI_SUCCESS;
    }
    if (Mode == 0) { return EFI_TIMEOUT; }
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
        UINT32 DigestSize = UseExpectedPolicy ? 32 : 0;
        assert(Size == 26 + DigestSize && Command[14] == 0 && Command[15] == DigestSize);
        if (UseExpectedPolicy) { assert(memcmp(Command + 16, ExpectedPcrDigest, 32) == 0); }
        assert(Read32(Command + 16 + DigestSize) == 1 &&
            Command[21 + DigestSize] == 0x0B && Command[22 + DigestSize] == 3);
        for (UINTN Index = 0; Index < 3; Index++) {
            assert(Command[23 + DigestSize + Index] == (UINT8)(SelectedMask >> (Index * 8)));
        }
        if (Mode == 4) { Write32(Response + 6, TPM_RC_VALUE); }
    } else if (Code == TPM_CC_PolicyCommandCode) {
        assert(Read32(Command + 14) == TPM_CC_Unseal);
        if (Mode == 5) { Write32(Response + 6, TPM_RC_VALUE); }
    } else if (Code == TPM_CC_PolicyGetDigest) {
        Write32(Response + 2, Mode == 6 ? 43 : 44); Response[11] = Mode == 6 ? 31 : 32;
    } else {
        assert(Code == TPM_CC_CreatePrimary && Mode == 9);
        // 固定线上编码基准，确保逐字段组包保持相同的存储父对象模板。
        const UINT8 ExpectedParentPublic[] = {
            0x00, 0x1A,                         // TPM2B_PUBLIC.size
            0x00, 0x01, 0x00, 0x0B,             // RSA、SHA256
            0x00, 0x03, 0x04, 0x72,             // objectAttributes
            0x00, 0x00,                         // authPolicy.size
            0x00, 0x06, 0x00, 0x80, 0x00, 0x43, // AES-128-CFB
            0x00, 0x10, 0x08, 0x00,             // scheme=NULL、RSA-2048
            0x00, 0x00, 0x00, 0x00,             // 默认指数
            0x00, 0x00                          // unique.rsa.size
        };
        assert(Size == 67);
        assert(memcmp(Command + 33, ExpectedParentPublic, sizeof(ExpectedParentPublic)) == 0);
        Write32(Response + 6, TPM_RC_VALUE);
    }
    return EFI_SUCCESS;
}

int main() {
    {
        const UINT8 Bytes[] = { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC };
        VALUE_READER Reader = { Bytes, sizeof(Bytes), 0 };
        UINT16 ShortValue = 0;
        UINT32 LongValue = 0;
        assert(ReadBe16(&Reader, &ShortValue) && ShortValue == 0x1234 && Reader.Offset == 2);
        assert(ReadBe32(&Reader, &LongValue) && LongValue == 0x56789ABC && Reader.Offset == 6);
        const UINT8 *View = Bytes;
        assert(!ReadBytes(&Reader, 1, &View) && View == Bytes && Reader.Offset == 6);
        assert(!ReadBe32(&Reader, &LongValue) && LongValue == 0x56789ABC && Reader.Offset == 6);
        Reader.Offset = 0;
        assert(!ReadBe16(&Reader, NULL) && Reader.Offset == 0);
        assert(ReadBytes(&Reader, 2, NULL) && Reader.Offset == 2);
        assert(ReadBytes(&Reader, 4, &View) && View == Bytes + 2 && Reader.Offset == 6);
        assert(ReadBytes(&Reader, 0, &View) && View == Bytes + 6);
        Reader.Offset = MAX_UINTN;
        assert(!ReadBytes(&Reader, 1, &View) && Reader.Offset == MAX_UINTN);
        Reader = VALUE_READER{ NULL, 1, 0 };
        assert(!ReadBytes(&Reader, 1, &View) && Reader.Offset == 0);
        Reader = VALUE_READER{};
        assert(ReadBytes(&Reader, 0, &View) && View == NULL);
        assert(!ReadBytes(NULL, 0, &View));
    }
    EFI_TCG2_PROTOCOL Protocol = {};
    Protocol.GetCapability = Capability; Protocol.SubmitCommand = Submit; Services.Stall = Stall;
    Protocol.HashLogExtendEvent = HashLog;
    TPMSecurity Tpm;
    TPM_SEALED_BLOB Blob = {}, Decoded = {};
    UINT8 Secret[8] = {}, Record[TPM_SEALED_RECORD_MAX], Copy[TPM_SEALED_RECORD_MAX];
    UINT32 Rc; UINTN Size, Needed = 0;
    Blob.NameSize = 36; Blob.ParentName[1] = 34; Blob.ParentName[3] = 0x0B;
    Blob.PublicSize = 48; Blob.Public[1] = 46; Blob.Public[3] = 8; Blob.Public[5] = 0x0B;
    Blob.Public[9] = 0x12; Blob.Public[11] = 32; Blob.Public[45] = 0x10;
    memset(Blob.Public + 12, 0x42, 32); Blob.PrivateSize = 18; Blob.Private[1] = 16;
    for (UINT32 Pcr = 0; Pcr < 24; Pcr++) {
        Blob.Sha256PcrMask = 1U << Pcr; Size = sizeof(Record);
        assert(TPMBlob::Encode(&Blob, Record, &Size) == EFI_SUCCESS); Needed = Size;
        assert(memcmp(Record, "TPMSEAL1", 8) == 0 && Record[8] == 1 && Record[16] == TPM_SEALED_POLICY_ONLY);
        assert(TPMBlob::Decode(Record, Size, &Decoded) == EFI_SUCCESS && Decoded.Sha256PcrMask == Blob.Sha256PcrMask);
        UINTN OutputSize = sizeof(Secret);
        assert(Tpm.Unseal(&Protocol, &Blob, TPM_SHA256_SELECTION::Single((Pcr + 1) % 24),
            Secret, &OutputSize, &Rc) == EFI_INVALID_PARAMETER && Calls == 0 && OutputSize == 0);
    }
    for (UINT8 Version : { 0, 2, 3, 4, 255 }) {
        memcpy(Copy, Record, Needed); Copy[8] = Version;
        assert(TPMBlob::Decode(Copy, Needed, &Decoded) == EFI_COMPROMISED_DATA && Decoded.PublicSize == 0);
    }
    memcpy(Copy, Record, Needed); memcpy(Copy, "TPMWRAP1", 8);
    assert(TPMBlob::Decode(Copy, Needed, &Decoded) == EFI_COMPROMISED_DATA && Decoded.PublicSize == 0);
    const UINT32 Masks[] = { BIT7 | BIT15, TPM_SHA256_PCR_MASK_ALL };
    for (UINT32 Mask : Masks) {
        Blob.Sha256PcrMask = Mask; Size = sizeof(Record);
        assert(TPMBlob::Encode(&Blob, Record, &Size) == EFI_SUCCESS);
        assert(TPMBlob::Decode(Record, Size, &Decoded) == EFI_SUCCESS && Decoded.Sha256PcrMask == Mask);
    }
    for (UINT32 Mask : { 0U, (1U << 24), 0xFFFFFFFFU }) {
        assert(Tpm.Seal(&Protocol, Secret, sizeof(Secret), TPM_SHA256_SELECTION{Mask}, &Decoded, &Rc) == EFI_INVALID_PARAMETER);
        assert(Tpm.SealForPcrDigest(&Protocol, Secret, sizeof(Secret),
            TPM_SHA256_SELECTION{Mask}, ExpectedPcrDigest, &Decoded, &Rc) == EFI_INVALID_PARAMETER);
        assert(Calls == 0);
    }
    assert(Tpm.SealForPcrDigest(&Protocol, Secret, sizeof(Secret),
        TPM_SHA256_SELECTION::Single(15), NULL, &Decoded, &Rc) == EFI_INVALID_PARAMETER);
    assert(Calls == 0 && Rc == MAX_UINT32 && Decoded.PublicSize == 0);
    Blob.Sha256PcrMask = BIT15; Blob.Public[9] |= 0x40; Size = sizeof(Record);
    assert(TPMBlob::Encode(&Blob, Record, &Size) == EFI_INVALID_PARAMETER);
    Blob.Public[9] = 0x12; assert(TPMBlob::Encode(&Blob, Record, &Size) == EFI_SUCCESS); Needed = Size;
    memset(ExpectedPcrDigest, 0x6C, sizeof(ExpectedPcrDigest));
    for (unsigned PolicyMode = 0; PolicyMode < 2; PolicyMode++) {
        UseExpectedPolicy = PolicyMode != 0;
        for (unsigned Test = 0; Test < 26; Test++) {
            SelectedMask = Test < 24 ? 1U << Test : Masks[Test - 24];
            for (Mode = 0; Mode < 10; Mode++) {
                if (Mode == 7) { continue; }
                Calls = Stalls = 0;
                EFI_STATUS Status = UseExpectedPolicy
                    ? Tpm.SealForPcrDigest(&Protocol, Secret, sizeof(Secret),
                        TPM_SHA256_SELECTION{SelectedMask}, ExpectedPcrDigest, &Decoded, &Rc)
                    : Tpm.Seal(&Protocol, Secret, sizeof(Secret),
                        TPM_SHA256_SELECTION{SelectedMask}, &Decoded, &Rc);
                assert(EFI_ERROR(Status) && Decoded.PublicSize == 0);
                if (Mode == 3) { assert(Calls == 50 && Stalls == 49 && Status == EFI_NOT_READY); }
                else { assert(Stalls == 0); }
                if (Mode == 0) { assert(Calls == 1 && Status == EFI_TIMEOUT); }
                if (Mode == 1 || Mode == 2) { assert(Calls == 1); }
                if (Mode == 4) { assert(Calls == 4); }
                if (Mode == 5) { assert(Calls == 5); }
                if (Mode == 6) { assert(Calls == 6); }
                if (Mode == 8) { assert(Calls == 3); }
                if (Mode == 9) { assert(Calls == 7); }
            }
        }
    }
    UseExpectedPolicy = FALSE;
    UINT8 Digest[32]; memset(ExtendDigest, 0xA5, 32);
    for (SelectedIndex = 0; SelectedIndex < 24; SelectedIndex++) {
        SelectedMask = 1U << SelectedIndex; Mode = 10; Calls = Stalls = 0;
        UINT32 Counter;
        assert(Tpm.ReadPcr(&Protocol, SelectedIndex, Digest, &Rc, &Counter) == EFI_SUCCESS && Counter == 7);
        for (UINT8 Byte : Digest) { assert(Byte == 0x42); }
        assert(Tpm.ExtendPcr(&Protocol, SelectedIndex, ExtendDigest, &Rc) == EFI_SUCCESS && Calls == 2 && Stalls == 0);
    }
    SelectedIndex = 15; SelectedMask = BIT15;
    for (Mode = 11; Mode <= 21; Mode++) {
        Calls = Stalls = 0; UINT32 Counter = 123;
        memset(Digest, 0xFF, 32);
        assert(EFI_ERROR(Tpm.ReadPcr(&Protocol, 15, Digest, &Rc, &Counter)) && Counter == 0);
        for (UINT8 Byte : Digest) { assert(Byte == 0); }
        if (Mode == 12) { assert(Calls == 50 && Stalls == 49); }
        Calls = Stalls = 0;
        assert(EFI_ERROR(Tpm.ExtendPcr(&Protocol, 15, ExtendDigest, &Rc)));
        assert(Calls <= 1 && Stalls == 0); // even RETRY/TESTING/YIELDED never replays Extend
    }
    Mode = 10; Calls = 0;
    assert(Tpm.ExtendPcr(&Protocol, 24, ExtendDigest, &Rc) == EFI_INVALID_PARAMETER && Calls == 0);
    for (Mode = 25; Mode <= 26; Mode++) {
        Calls = Stalls = 0;
        assert(Tpm.ExtendPcr(&Protocol, 15, ExtendDigest, &Rc) == EFI_NOT_READY);
        assert(Calls == 1 && Stalls == 0);
    }
    Mode = 10; Calls = 0;
    const UINT8 EventData[] = { 'e', 'n', 'd' };
    assert(Tpm.MeasureAndExtend(&Protocol, 15, ExtendDigest, 32, EV_NO_ACTION, EventData, 3) == EFI_INVALID_PARAMETER);
    assert(Events == 0 && Calls == 0);
    for (Mode = 22; Mode <= 24; Mode++) {
        assert(Tpm.MeasureAndExtend(&Protocol, 15, ExtendDigest, 32, EV_EFI_ACTION, EventData, 3) ==
            (Mode == 22 ? EFI_VOLUME_FULL : Mode == 23 ? EFI_TIMEOUT : EFI_SUCCESS));
        assert(Events == Mode - 21 && Calls == 0);
    }
    UINT32 Seed = 12345; Mode = 7;
    for (UINTN Test = 0; Test < 10000; Test++) {
        for (UINTN Index = 0; Index < sizeof(Copy); Index++) {
            Seed = Seed * 1664525U + 1013904223U; Copy[Index] = (UINT8)(Seed >> 24);
        }
        if (Test & 1) { memcpy(Copy, Record, 40); }
        (void)TPMBlob::Decode(Copy, Test % sizeof(Copy), &Decoded);
        for (UINTN Index = 0; Index < sizeof(Fuzz); Index++) {
            Seed = Seed * 1664525U + 1013904223U; Fuzz[Index] = (UINT8)(Seed >> 24);
        }
        if (Test & 1) { Fuzz[0] = 0x80; Fuzz[1] = 1; Write32(Fuzz + 2, 10 + Test % 4087); }
        assert(EFI_ERROR(Tpm.Seal(&Protocol, Secret, sizeof(Secret), TPM_SHA256_SELECTION::Single(15), &Decoded, &Rc)));
    }
    puts("PASS: v1-only TPMSEAL1 codec, unknown versions/magic rejected, policy-only template, all 24 PCRs and multi-PCR selections.");
    puts("PASS: PCR Read/Extend exact wire fields, one-shot Extend (including busy/timeout), bank/capability/error guards.");
    puts("PASS: logged MeasureAndExtend event framing, EV_NO_ACTION refusal, no retry on VOLUME_FULL/timeout.");
    puts("PASS: Seal failure cleanup, selection mismatch without I/O, and 20,000 sanitizer fuzz cases.");
    puts("PASS: explicit expected PCR digest uses trial PolicyPCR size=32; all selections and failure cleanup.");
}
