// 仅主机 mock：不定位真实 UEFI 协议，不访问 TPM、磁盘或主板变量。
#include "../MyPkg/Application/BootSecurity/BootSecurity.h"
#include "../MyPkg/Application/SealSecret-DoNotShipToUEFI/SealSecret.h"
#include "../MyPkg/Application/Unlocker/Unlocker.h"
#include "../MyPkg/Application/NVRAM/UEFINvram.h"
extern "C" {
#include <Guid/GlobalVariable.h>
#include <Library/BaseLib.h>
#include <Library/BaseCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
}
#include <openssl/sha.h>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

EFI_GUID gEfiNvmExpressPassThruProtocolGuid = EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL_GUID;
EFI_GUID gEfiGlobalVariableGuid = EFI_GLOBAL_VARIABLE;
EFI_GUID gEfiTcg2ProtocolGuid = EFI_TCG2_PROTOCOL_GUID;
static EFI_RUNTIME_SERVICES Runtime = {};
EFI_RUNTIME_SERVICES *gRT = &Runtime;
static EFI_BOOT_SERVICES Boot = {};
EFI_BOOT_SERVICES *gBS = &Boot;
static EFI_TCG2_PROTOCOL Tcg2 = {};
static EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL Controller = {};
static BOOT_SECURITY_CONFIG Config;
static UINT8 CurrentPcr[32], SealedPcr[32], StoredSecret[128];
static TPM_SEALED_BLOB StoredBlob;
static UINTN StoredSecretSize, Outstanding;
static std::vector<UINT8> Variable;
static BOOLEAN VariableExists, SecureBootEnabled, Locked, MbrPending, Frozen;
static UINTN ControllerCount, NamespaceCount;
static unsigned Extends, PcrReads, LocateCalls, Seals, Unseals, Kdfs, Generations;
static unsigned AtaReads, SscReads, AtaUnlocks, SscUnlocks, MbrSets, Writes, Deletes;
static unsigned AtaFreezes;
static unsigned ProtocolReads;
static BOOLEAN AdvertisedTcg, AdvertisedAta;
static NVME_TCG_SSC_KIND DiscoveryKind;
static EFI_STATUS ProtocolStatus, DiscoveryStatus;
static EFI_STATUS FreezeStatus;
static unsigned FailExtendAt, FailReadAt;
static EFI_STATUS KdfStatus, GenerateStatus, DiskStatus, MbrStatus, UnsealStatus;
static EFI_STATUS GetSecureBootStatus, WriteStatus, DeleteStatus;
static BOOLEAN SecuritySupported, CorruptReadBack;
static BOOLEAN IgnoreDelete;
static UINT32 StoredAttributes;
static BOOLEAN FactoryMode;
static unsigned CorruptPcrReadAt;
static CONST UINT8 *SecretBuffer, *UnsealedBuffer, *PasswordBuffer;
static UINTN SecretCapacity, UnsealedCapacity, PasswordCapacity;
static unsigned HandoffBlocks;

VOID *EFIAPI ZeroMem(VOID *Data, UINTN Size) { return memset(Data, 0, Size); }
VOID *EFIAPI CopyMem(VOID *To, CONST VOID *From, UINTN Size) { return memmove(To, From, Size); }
INTN EFIAPI CompareMem(CONST VOID *A, CONST VOID *B, UINTN Size) { return memcmp(A, B, Size); }
VOID *EFIAPI AllocatePool(UINTN Size) {
    VOID *Data = malloc(Size);
    assert(Data != NULL);
    Outstanding++;
    return Data;
}
VOID EFIAPI FreePool(VOID *Data) {
    assert(Data != NULL && Outstanding != 0);
    Outstanding--;
    free(Data);
}
BOOLEAN EFIAPI Sha256HashAll(CONST VOID *Data, UINTN Size, UINT8 *Hash) {
    return SHA256((CONST unsigned char *)Data, Size, Hash) != NULL;
}
VOID EFIAPI CpuDeadLoop() { HandoffBlocks++; } // 仅测试替身，不执行 CPU 停机

static void ExtendValue(CONST UINT8 *Old, CONST UINT8 *Digest, UINT8 *New) {
    UINT8 Composite[64];
    memcpy(Composite, Old, 32); memcpy(Composite + 32, Digest, 32);
    assert(Sha256HashAll(Composite, sizeof(Composite), New));
}
static EFI_STATUS EFIAPI GetVariable(
    CHAR16 *Name, EFI_GUID *, UINT32 *Attributes, UINTN *Size, VOID *Data) {
    if (Name[0] == L'S') {
        if (GetSecureBootStatus != EFI_SUCCESS) { return GetSecureBootStatus; }
        assert(Data != NULL && *Size == 1);
        *(UINT8 *)Data = SecureBootEnabled; *Size = 1; *Attributes = 6;
        return EFI_SUCCESS;
    }
    assert(Name[0] == L'A');
    if (!VariableExists) { return EFI_NOT_FOUND; }
    *Attributes = StoredAttributes;
    if (Data == NULL || *Size < Variable.size()) {
        *Size = Variable.size();
        return EFI_BUFFER_TOO_SMALL;
    }
    memcpy(Data, Variable.data(), Variable.size()); *Size = Variable.size();
    if (CorruptReadBack) { ((UINT8 *)Data)[0] ^= 1; }
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI SetVariable(
    CHAR16 *Name, EFI_GUID *, UINT32 Attributes, UINTN Size, VOID *Data) {
    assert(Name[0] == L'A');
    if (Size == 0) {
        assert(Attributes == 0 && Data == NULL);
        Deletes++;
        if (DeleteStatus != EFI_SUCCESS) { return DeleteStatus; }
        if (IgnoreDelete) { return EFI_SUCCESS; }
        VariableExists = FALSE; Variable.clear();
        return EFI_SUCCESS;
    }
    Writes++;
    if (WriteStatus != EFI_SUCCESS) { return WriteStatus; }
    assert(Attributes == 3 && Data != NULL);
    Variable.assign((UINT8 *)Data, (UINT8 *)Data + Size); VariableExists = TRUE;
    StoredAttributes = Attributes;
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI LocateHandles(
    EFI_LOCATE_SEARCH_TYPE, EFI_GUID *, VOID *, UINTN *Count, EFI_HANDLE **Handles) {
    LocateCalls++; *Count = ControllerCount; *Handles = NULL;
    if (ControllerCount != 0) {
        *Handles = (EFI_HANDLE *)AllocatePool(ControllerCount * sizeof(EFI_HANDLE));
        for (UINTN Index = 0; Index < ControllerCount; Index++) { (*Handles)[Index] = &Controller; }
    }
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI HandleProtocol(EFI_HANDLE, EFI_GUID *, VOID **Interface) {
    *Interface = &Controller; return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI LocateProtocol(EFI_GUID *Guid, VOID *, VOID **Interface) {
    assert(Guid == &gEfiTcg2ProtocolGuid);
    *Interface = &Tcg2; return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI NextNamespace(EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *, UINT32 *Namespace) {
    if (*Namespace == MAX_UINT32) {
        if (NamespaceCount == 0) { return EFI_NOT_FOUND; }
        *Namespace = 1; return EFI_SUCCESS;
    }
    if (NamespaceCount > 1) { *Namespace = 2; return EFI_SUCCESS; }
    return EFI_NOT_FOUND;
}

// 传输及设备操作 mock；实际底层库由各自的独立测试覆盖。
NVMeCommand::NVMeCommand(EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *Device)
    : _controller(Device), _transport{} {}
EFI_STATUS NVMeCommand::ReadIdentity(NVME_IDENTITY *Identity) {
    *Identity = {};
    memcpy(Identity->Model, "model", 6); memcpy(Identity->Serial, "current-serial", 15);
    Identity->SecuritySendReceiveSupported = TRUE;
    return EFI_SUCCESS;
}
NVMeSecurity::NVMeSecurity(NVMeCommand &Commands)
    : _commands(Commands), _last_tcg{}, _has_tcg(FALSE) {}
EFI_STATUS NVMeSecurity::ReadSecurityProtocols(NVME_SECURITY_PROTOCOLS *Protocols) {
    ProtocolReads++; *Protocols = {};
    if (ProtocolStatus != EFI_SUCCESS) { return ProtocolStatus; }
    Protocols->TcgSscSupported = AdvertisedTcg;
    Protocols->AtaSecuritySupported = AdvertisedAta;
    return EFI_SUCCESS;
}
EFI_STATUS NVMeSecurity::ReadDiscovery(NVME_TCG_DISCOVERY *Discovery) {
    SscReads++; *Discovery = {};
    if (DiscoveryStatus != EFI_SUCCESS) { return DiscoveryStatus; }
    if (!SecuritySupported) { return EFI_UNSUPPORTED; }
    Discovery->Kind = DiscoveryKind;
    Discovery->LockingFeature.LockingSupported = TRUE;
    Discovery->LockingFeature.LockingEnabled = TRUE;
    Discovery->LockingFeature.Locked = Locked;
    Discovery->LockingFeature.MbrShadowSupported = TRUE;
    Discovery->LockingFeature.MbrEnabled = TRUE;
    Discovery->LockingFeature.MbrDone = !MbrPending;
    return EFI_SUCCESS;
}
EFI_STATUS NVMeSecurity::ReadAtaSecurityStatus(NVME_ATA_SECURITY_STATUS *Ata) {
    AtaReads++; *Ata = {};
    Ata->ProtocolSupported = SecuritySupported;
    Ata->SecurityFeature.Supported = SecuritySupported;
    Ata->SecurityFeature.Enabled = TRUE;
    Ata->SecurityFeature.Locked = Locked;
    Ata->SecurityFeature.Frozen = Frozen;
    return EFI_SUCCESS;
}
EFI_STATUS NVMeSecurity::UnlockGlobalRangeUser1(CONST UINT8 *Password, UINT32 Size) {
    assert(Size == 32 && Password[0] == 0x5A); SscUnlocks++; return DiskStatus;
}
EFI_STATUS NVMeSecurity::UnlockAtaUser(CONST UINT8 *Password, UINT32 Size) {
    assert(Size == 32 && Password[0] == 0x5A); AtaUnlocks++; return DiskStatus;
}
EFI_STATUS NVMeSecurity::FreezeAtaSecurity() {
    assert(AtaUnlocks == 1 && DiskStatus == EFI_SUCCESS);
    AtaFreezes++;
    return FreezeStatus;
}
EFI_STATUS NVMeSecurity::SetMbrDoneUser1(CONST UINT8 *Password, UINT32 Size) {
    assert(Size == 32 && Password[0] == 0x5A); MbrSets++; return MbrStatus;
}
TPMCommand::TPMCommand() { ZeroMem(&_comm_body, sizeof(_comm_body)); }
TPMCommand::~TPMCommand() { ZeroMem(&_comm_body, sizeof(_comm_body)); }
EFI_STATUS TPMCommand::ReadPcr(
    EFI_TCG2_PROTOCOL *Protocol, UINT32 Index, UINT8 *Digest, UINT32 *Rc, UINT32 *) {
    assert(Protocol == &Tcg2 && Index == 15); PcrReads++; *Rc = 0;
    if (FactoryMode && PcrReads == 2) {
        for (UINTN Byte = 0; Byte < SecretCapacity; Byte++) {
            assert(SecretBuffer[Byte] == 0);
        }
    }
    if (PcrReads == FailReadAt) { return EFI_DEVICE_ERROR; }
    memcpy(Digest, CurrentPcr, 32);
    if (PcrReads == CorruptPcrReadAt) { Digest[0] ^= 1; }
    return EFI_SUCCESS;
}
EFI_STATUS TPMCommand::ExtendPcr(
    EFI_TCG2_PROTOCOL *Protocol, UINT32 Index, CONST UINT8 *Digest, UINT32 *Rc) {
    assert(Protocol == &Tcg2 && Index == 15); Extends++; *Rc = 0;
    if (Extends == 2) {
        // 流程在关闭 B 窗口前已清除所有明文缓冲区。
        const UINT8 *Buffers[] = { SecretBuffer, UnsealedBuffer, PasswordBuffer };
        const UINTN Sizes[] = { SecretCapacity, UnsealedCapacity, PasswordCapacity };
        for (UINTN Buffer = 0; Buffer < 3; Buffer++) {
            for (UINTN Index = 0; Index < Sizes[Buffer]; Index++) {
                assert(Buffers[Buffer][Index] == 0);
            }
        }
    }
    ExtendValue(CurrentPcr, Digest, CurrentPcr);
    return Extends == FailExtendAt ? EFI_TIMEOUT : EFI_SUCCESS;
}
EFI_STATUS TPMSecurity::Seal(
    EFI_TCG2_PROTOCOL *, CONST UINT8 *Secret, UINTN Size, TPM_SHA256_SELECTION Selection,
    TPM_SEALED_BLOB *Blob, UINT32 *Rc) {
    assert(Selection.Sha256Mask == BIT15 && Size == 32); Seals++; *Rc = 0;
    memcpy(StoredSecret, Secret, Size); StoredSecretSize = Size;
    memcpy(SealedPcr, CurrentPcr, 32);
    *Blob = {}; Blob->Sha256PcrMask = BIT15;
    Blob->NameSize = 36; PutBe16(Blob->ParentName, 34); PutBe16(Blob->ParentName + 2, 0x0B);
    Blob->PublicSize = 80; PutBe16(Blob->Public, 78);
    PutBe16(Blob->Public + 2, 8); PutBe16(Blob->Public + 4, 0x0B);
    PutBe32(Blob->Public + 6, TPM_SEALED_OBJECT_ATTRIBUTES); PutBe16(Blob->Public + 10, 32);
    PutBe16(Blob->Public + 44, 0x10); PutBe16(Blob->Public + 46, 32);
    Blob->PrivateSize = 4; PutBe16(Blob->Private, 2);
    assert(TPMBlob::IsValid(Blob)); StoredBlob = *Blob; return EFI_SUCCESS;
}
EFI_STATUS TPMSecurity::Unseal(
    EFI_TCG2_PROTOCOL *, CONST TPM_SEALED_BLOB *Blob, TPM_SHA256_SELECTION Selection,
    UINT8 *Secret, UINTN *Size, UINT32 *Rc) {
    assert(Selection.Sha256Mask == BIT15); Unseals++; *Rc = 0;
    assert(memcmp(SealedPcr, CurrentPcr, 32) == 0);
    UnsealedBuffer = Secret; UnsealedCapacity = *Size;
    // 模拟 TPM 拒绝被修改的对象；真实 TPM 完整性检查由私有 swtpm 测试覆盖。
    if (Blob->Sha256PcrMask != StoredBlob.Sha256PcrMask ||
        Blob->NameSize != StoredBlob.NameSize || Blob->PublicSize != StoredBlob.PublicSize ||
        Blob->PrivateSize != StoredBlob.PrivateSize ||
        memcmp(Blob->ParentName, StoredBlob.ParentName, StoredBlob.NameSize) != 0 ||
        memcmp(Blob->Public, StoredBlob.Public, StoredBlob.PublicSize) != 0 ||
        memcmp(Blob->Private, StoredBlob.Private, StoredBlob.PrivateSize) != 0) {
        *Rc = 0x19F;
        return EFI_SECURITY_VIOLATION;
    }
    if (UnsealStatus != EFI_SUCCESS) {
        memset(Secret, 0x33, *Size); return UnsealStatus;
    }
    assert(*Size >= StoredSecretSize);
    memcpy(Secret, StoredSecret, StoredSecretSize);
    *Size = StoredSecretSize; return EFI_SUCCESS;
}
EFI_STATUS TPMSecurity::SealForPcrDigest(
    EFI_TCG2_PROTOCOL *Protocol, CONST UINT8 *Secret, UINTN Size, TPM_SHA256_SELECTION Selection,
    CONST UINT8 *ExpectedPcrDigest, TPM_SEALED_BLOB *Blob, UINT32 *Rc) {
    UINT8 ExpectedB[32], Digest[32];
    ExtendValue(Config.ExpectedPcrA, Config.EnterDigest, ExpectedB);
    assert(Sha256HashAll(ExpectedB, sizeof(ExpectedB), Digest));
    assert(memcmp(Digest, ExpectedPcrDigest, 32) == 0);
    assert(memcmp(ExpectedB, CurrentPcr, 32) != 0);
    EFI_STATUS Status = Seal(Protocol, Secret, Size, Selection, Blob, Rc);
    memcpy(SealedPcr, ExpectedB, 32);
    return Status;
}

static EFI_STATUS Generate(CONST NVME_IDENTITY *, UINT8 *Secret, UINTN *Size) {
    Generations++;
    SecretBuffer = Secret; SecretCapacity = *Size;
    memset(Secret, 0xAA, *Size);
    if (GenerateStatus != EFI_SUCCESS) { return GenerateStatus; }
    assert(*Size >= 32); memset(Secret, 0xAA, 32); *Size = 32; return EFI_SUCCESS;
}
static EFI_STATUS Derive(
    CONST UINT8 *Secret, UINTN Size, CONST NVME_IDENTITY *Identity, BOOT_DISK_SECURITY Protocol,
    UINT8 *Password, UINTN *PasswordSize) {
    Kdfs++; assert(Size == 32 && Secret[0] == 0xAA);
    assert(Protocol == BOOT_DISK_SECURITY::TcgSsc || Protocol == BOOT_DISK_SECURITY::Ata);
    assert(strcmp(Identity->Serial, "current-serial") == 0);
    PasswordBuffer = Password; PasswordCapacity = *PasswordSize;
    memset(Password, 0x5A, *PasswordSize);
    if (KdfStatus != EFI_SUCCESS) { return KdfStatus; }
    assert(*PasswordSize >= 32); memset(Password, 0x5A, 32); *PasswordSize = 32; return EFI_SUCCESS;
}
// 测试包装注入 mock；两个生产模块各自在自己的入口绑定算法。
static EFI_STATUS RunSealSecret(
    CONST BOOT_SECURITY_CONFIG &Settings, CONST BOOT_SECURITY_SERVICES &Services,
    BOOT_SECURITY_RESULT *Result) {
    return RunSealSecret(Settings, Services, Generate, Result);
}
static EFI_STATUS RunUnlocker(
    CONST BOOT_SECURITY_CONFIG &Settings, CONST BOOT_SECURITY_SERVICES &Services,
    BOOT_SECURITY_RESULT *Result) {
    return RunUnlocker(Settings, Services, Derive, Result);
}
static void ResetBoot() {
    assert(Outstanding == 0);
    memcpy(CurrentPcr, Config.ExpectedPcrA, 32);
    Extends = PcrReads = LocateCalls = Seals = Unseals = Kdfs = Generations = 0;
    AtaReads = SscReads = AtaUnlocks = SscUnlocks = MbrSets = Writes = Deletes = 0;
    AtaFreezes = 0; FreezeStatus = EFI_SUCCESS;
    ProtocolReads = 0; AdvertisedTcg = AdvertisedAta = TRUE;
    DiscoveryKind = NVME_TCG_SSC_KIND::Opal2;
    ProtocolStatus = DiscoveryStatus = EFI_SUCCESS;
    FailExtendAt = FailReadAt = 0;
    CorruptPcrReadAt = 0; FactoryMode = FALSE;
    HandoffBlocks = 0;
    SecretBuffer = UnsealedBuffer = PasswordBuffer = NULL;
    SecretCapacity = UnsealedCapacity = PasswordCapacity = 0;
    KdfStatus = GenerateStatus = DiskStatus = MbrStatus = UnsealStatus = EFI_SUCCESS;
    GetSecureBootStatus = WriteStatus = DeleteStatus = EFI_SUCCESS;
    SecureBootEnabled = Locked = MbrPending = SecuritySupported = TRUE;
    Frozen = CorruptReadBack = FALSE; ControllerCount = NamespaceCount = 1;
    IgnoreDelete = FALSE; StoredAttributes = 3;
}
static void ResetFactoryBoot() {
    ResetBoot();
    FactoryMode = TRUE;
    UINT8 ExpectedB[32];
    ExtendValue(Config.ExpectedPcrA, Config.EnterDigest, ExpectedB);
    ExtendValue(ExpectedB, Config.CloseDigest, CurrentPcr);
}
static void AssertFactoryClosed(CONST BOOT_SECURITY_RESULT &Result) {
    UINT8 B[32], C[32];
    ExtendValue(Config.ExpectedPcrA, Config.EnterDigest, B);
    ExtendValue(B, Config.CloseDigest, C);
    assert(Extends == 0 && Result.HandoffAllowed && Result.PhaseStatus == EFI_SUCCESS);
    assert(memcmp(CurrentPcr, C, 32) == 0 && Outstanding == 0 && Unseals == 0);
}
static void AssertClosed(CONST BOOT_SECURITY_RESULT &Result, BOOLEAN Handoff = TRUE) {
    UINT8 B[32], C[32];
    ExtendValue(Config.ExpectedPcrA, Config.EnterDigest, B);
    ExtendValue(B, Config.CloseDigest, C);
    assert(Extends == 2 && Result.HandoffAllowed == Handoff && Result.PhaseStatus == EFI_SUCCESS);
    assert(memcmp(CurrentPcr, C, 32) == 0 && Outstanding == 0);
}
int main() {
    Runtime.GetVariable = GetVariable; Runtime.SetVariable = SetVariable;
    Boot.LocateHandleBuffer = LocateHandles; Boot.HandleProtocol = HandleProtocol;
    Boot.LocateProtocol = LocateProtocol;
    Controller.GetNextNamespace = NextNamespace;
    BOOT_SECURITY_SERVICES Services = { &Boot, &Runtime, &Tcg2 };
    Config = GetBootSecurityConfig();
    assert(Config.Configured && Config.DiskSecurity == BOOT_DISK_SECURITY::Auto);
    UINT8 TestDigest[32], ZeroDigest[32] = {};
    assert(memcmp(Config.ExpectedPcrA, ZeroDigest, 32) == 0);
    CONST CHAR8 EnterLabel[] = "PunchOS-PCR15-Test-Enter-v1";
    CONST CHAR8 CloseLabel[] = "PunchOS-PCR15-Test-Close-v1";
    assert(Sha256HashAll(EnterLabel, sizeof(EnterLabel) - 1, TestDigest));
    assert(memcmp(Config.EnterDigest, TestDigest, 32) == 0);
    assert(Sha256HashAll(CloseLabel, sizeof(CloseLabel) - 1, TestDigest));
    assert(memcmp(Config.CloseDigest, TestDigest, 32) == 0);
    assert(ValidateBootSecurityConfig(Config) == EFI_SUCCESS);
    Config.Configured = FALSE; // 单独验证关闭开关，不沿用已启用的测试默认值。
    BOOT_SECURITY_RESULT Result = {};
    assert(RunSealSecret(Config, Services, &Result) == EFI_UNSUPPORTED);
    assert(!Result.HandoffAllowed && Extends == 0 && LocateCalls == 0);
    assert(BootSecurityEntry(RunUnlocker, Config) == EFI_UNSUPPORTED && HandoffBlocks == 0);
    Config.Configured = TRUE; Config.DiskSecurity = BOOT_DISK_SECURITY::TcgSsc;
    memset(Config.ExpectedPcrA, 0xA0, 32);
    memset(Config.EnterDigest, 0x11, 32); memset(Config.CloseDigest, 0x22, 32);
    ResetFactoryBoot();
    assert(RunSealSecret(Config, Services, &Result) == EFI_SUCCESS);
    AssertFactoryClosed(Result);
    assert(Generations == 1 && Seals == 1 && Unseals == 0 && Writes == 1);
    assert(SscUnlocks == 0 && AtaUnlocks == 0 && VariableExists);
    const std::vector<UINT8> ValidRecord = Variable;
    UINT8 Encoded[TPM_SEALED_RECORD_MAX] = {};
    UINTN EncodedSize = sizeof(Encoded);
    assert(TPMBlob::Encode(&StoredBlob, Encoded, &EncodedSize) == EFI_SUCCESS);
    assert(Variable.size() == EncodedSize && memcmp(Variable.data(), Encoded, EncodedSize) == 0);
    ResetBoot();
    assert(RunUnlocker(Config, Services, &Result) == EFI_SUCCESS);
    AssertClosed(Result);
    assert(Unseals == 1 && Kdfs == 1 && SscUnlocks == 1 && MbrSets == 1 && AtaReads == 0);
    Config.DiskSecurity = BOOT_DISK_SECURITY::Auto;
    for (NVME_TCG_SSC_KIND Kind : {NVME_TCG_SSC_KIND::Opal2, NVME_TCG_SSC_KIND::Opal1,
                                   NVME_TCG_SSC_KIND::Pyrite2, NVME_TCG_SSC_KIND::Pyrite1}) {
        ResetBoot(); DiscoveryKind = Kind; Frozen = TRUE;
        assert(RunUnlocker(Config, Services, &Result) == EFI_SUCCESS);
        AssertClosed(Result);
        assert(ProtocolReads == 1 && SscReads == 1 && SscUnlocks == 1 && AtaReads == 0);
    }
    ResetBoot(); AdvertisedTcg = FALSE;
    assert(RunUnlocker(Config, Services, &Result) == EFI_SUCCESS);
    AssertClosed(Result);
    assert(SscReads == 0 && AtaReads == 1 && AtaUnlocks == 1 && AtaFreezes == 1);
    ResetBoot(); AdvertisedTcg = AdvertisedAta = FALSE;
    assert(RunUnlocker(Config, Services, &Result) == EFI_UNSUPPORTED);
    AssertClosed(Result); assert(SscReads == 0 && AtaReads == 0 && Unseals == 0);
    ResetBoot(); ProtocolStatus = EFI_TIMEOUT;
    assert(RunUnlocker(Config, Services, &Result) == EFI_TIMEOUT);
    AssertClosed(Result); assert(SscReads == 0 && AtaReads == 0 && Unseals == 0);
    ResetBoot(); DiscoveryStatus = EFI_DEVICE_ERROR;
    assert(RunUnlocker(Config, Services, &Result) == EFI_DEVICE_ERROR);
    AssertClosed(Result); assert(AtaReads == 0 && Unseals == 0);
    ResetBoot(); DiskStatus = EFI_ACCESS_DENIED;
    assert(RunUnlocker(Config, Services, &Result) == EFI_ACCESS_DENIED);
    AssertClosed(Result); assert(SscUnlocks == 1 && AtaReads == 0 && AtaUnlocks == 0);
    ResetFactoryBoot();
    assert(RunSealSecret(Config, Services, &Result) == EFI_SUCCESS);
    AssertFactoryClosed(Result); assert(ProtocolReads == 1 && SscReads == 1 && AtaReads == 0);
    puts("PASS: enabled zero-A test configuration, exact phase-label hashes, automatic SSC/ATA selection and no error downgrade.");
    Config.DiskSecurity = BOOT_DISK_SECURITY::TcgSsc;
    ResetBoot(); Locked = MbrPending = FALSE;
    assert(RunUnlocker(Config, Services, &Result) == EFI_SUCCESS);
    AssertClosed(Result);
    assert(Unseals == 0 && Kdfs == 0 && SscUnlocks == 0);
    ResetBoot(); VariableExists = FALSE;
    assert(RunUnlocker(Config, Services, &Result) == EFI_NOT_FOUND);
    AssertClosed(Result); assert(LocateCalls == 0 && Unseals == 0);
    VariableExists = TRUE; Variable = ValidRecord;
    ResetBoot(); SecureBootEnabled = FALSE;
    assert(RunUnlocker(Config, Services, &Result) == EFI_SECURITY_VIOLATION);
    AssertClosed(Result); assert(Deletes == 1 && !VariableExists && LocateCalls == 0);
    VariableExists = TRUE; Variable = ValidRecord;
    ResetBoot(); SecureBootEnabled = FALSE; DeleteStatus = EFI_WRITE_PROTECTED;
    assert(RunUnlocker(Config, Services, &Result) == EFI_WRITE_PROTECTED);
    AssertClosed(Result, FALSE); assert(Deletes == 1 && VariableExists && LocateCalls == 0);
    ResetBoot(); GetSecureBootStatus = EFI_DEVICE_ERROR;
    assert(RunUnlocker(Config, Services, &Result) == EFI_DEVICE_ERROR);
    AssertClosed(Result); assert(Deletes == 0 && LocateCalls == 0);
    ResetBoot(); SecureBootEnabled = FALSE; StoredAttributes = 7;
    assert(RunUnlocker(Config, Services, &Result) == EFI_SECURITY_VIOLATION);
    AssertClosed(Result); assert(Deletes == 1 && !VariableExists);
    VariableExists = TRUE; Variable = ValidRecord;
    ResetBoot(); SecureBootEnabled = FALSE; IgnoreDelete = TRUE;
    assert(RunUnlocker(Config, Services, &Result) == EFI_COMPROMISED_DATA);
    AssertClosed(Result, FALSE); assert(Deletes == 1 && VariableExists);
    ResetBoot(); StoredAttributes = 7;
    assert(RunUnlocker(Config, Services, &Result) == EFI_ACCESS_DENIED);
    AssertClosed(Result); assert(Deletes == 0 && Unseals == 0);
    ResetBoot(); ControllerCount = 2;
    assert(RunUnlocker(Config, Services, &Result) == EFI_UNSUPPORTED);
    AssertClosed(Result); assert(Unseals == 0);
    ResetBoot(); NamespaceCount = 2;
    assert(RunUnlocker(Config, Services, &Result) == EFI_UNSUPPORTED);
    AssertClosed(Result); assert(Unseals == 0);
    ResetBoot(); ControllerCount = 0;
    assert(RunUnlocker(Config, Services, &Result) == EFI_NOT_FOUND);
    AssertClosed(Result); assert(Unseals == 0);
    ResetBoot(); NamespaceCount = 0;
    assert(RunUnlocker(Config, Services, &Result) == EFI_NOT_FOUND);
    AssertClosed(Result); assert(Unseals == 0);
    ResetBoot(); SecuritySupported = FALSE;
    assert(RunUnlocker(Config, Services, &Result) == EFI_UNSUPPORTED);
    AssertClosed(Result); assert(AtaReads == 0 && Unseals == 0);
    ResetBoot(); Variable[20] ^= 1;
    assert(RunUnlocker(Config, Services, &Result) == EFI_COMPROMISED_DATA);
    AssertClosed(Result); assert(Unseals == 0); Variable = ValidRecord;
    ResetBoot(); PutLe32(Variable.data() + 36, BIT7);
    assert(RunUnlocker(Config, Services, &Result) == EFI_SECURITY_VIOLATION);
    AssertClosed(Result); assert(Unseals == 0); Variable = ValidRecord;
    ResetBoot(); Variable.back() ^= 1;
    TPM_SEALED_BLOB TamperedBlob = {};
    assert(TPMBlob::Decode(Variable.data(), Variable.size(), &TamperedBlob) == EFI_SUCCESS);
    assert(RunUnlocker(Config, Services, &Result) == EFI_SECURITY_VIOLATION);
    AssertClosed(Result); assert(Unseals == 1 && Kdfs == 0 && SscUnlocks == 0);
    Variable = ValidRecord;
    ResetBoot(); UnsealStatus = EFI_SECURITY_VIOLATION;
    assert(RunUnlocker(Config, Services, &Result) == EFI_SECURITY_VIOLATION);
    AssertClosed(Result); assert(Kdfs == 0 && SscUnlocks == 0);
    ResetBoot(); KdfStatus = EFI_UNSUPPORTED;
    assert(RunUnlocker(Config, Services, &Result) == EFI_UNSUPPORTED);
    AssertClosed(Result); assert(SscUnlocks == 0);
    ResetBoot(); DiskStatus = EFI_ACCESS_DENIED;
    assert(RunUnlocker(Config, Services, &Result) == EFI_ACCESS_DENIED);
    AssertClosed(Result); assert(SscUnlocks == 1 && MbrSets == 0 && AtaReads == 0);
    ResetBoot(); Config.DiskSecurity = BOOT_DISK_SECURITY::Ata;
    assert(RunUnlocker(Config, Services, &Result) == EFI_SUCCESS);
    AssertClosed(Result); assert(AtaUnlocks == 1 && AtaFreezes == 1 && SscReads == 0 && MbrSets == 0);
    ResetBoot(); DiskStatus = EFI_ACCESS_DENIED;
    assert(RunUnlocker(Config, Services, &Result) == EFI_ACCESS_DENIED);
    AssertClosed(Result); assert(AtaUnlocks == 1 && AtaFreezes == 0);
    ResetBoot(); FreezeStatus = EFI_TIMEOUT;
    assert(RunUnlocker(Config, Services, &Result) == EFI_TIMEOUT);
    AssertClosed(Result); assert(AtaUnlocks == 1 && AtaFreezes == 1 && SscReads == 0);
    ResetBoot(); Locked = FALSE;
    assert(RunUnlocker(Config, Services, &Result) == EFI_SUCCESS);
    AssertClosed(Result); assert(AtaUnlocks == 0 && AtaFreezes == 0 && Unseals == 0);
    ResetBoot(); Frozen = TRUE;
    assert(RunUnlocker(Config, Services, &Result) == EFI_ACCESS_DENIED);
    AssertClosed(Result); assert(Unseals == 0 && AtaUnlocks == 0);
    Config.DiskSecurity = BOOT_DISK_SECURITY::TcgSsc;
    ResetFactoryBoot(); GenerateStatus = EFI_UNSUPPORTED;
    assert(RunSealSecret(Config, Services, &Result) == EFI_UNSUPPORTED);
    AssertFactoryClosed(Result); assert(Seals == 0 && Writes == 0 && Deletes == 0);
    ResetFactoryBoot(); WriteStatus = EFI_OUT_OF_RESOURCES;
    assert(RunSealSecret(Config, Services, &Result) == EFI_OUT_OF_RESOURCES);
    AssertFactoryClosed(Result); assert(Writes == 1);
    ResetFactoryBoot(); CorruptReadBack = TRUE;
    assert(RunSealSecret(Config, Services, &Result) == EFI_COMPROMISED_DATA);
    AssertFactoryClosed(Result); assert(Writes == 1);
    ResetBoot();
    assert(RunSealSecret(Config, Services, &Result) == EFI_SECURITY_VIOLATION);
    assert(Extends == 0 && !Result.HandoffAllowed && Seals == 0 && Writes == 0);
    ResetFactoryBoot(); DeleteStatus = EFI_WRITE_PROTECTED;
    assert(RunSealSecret(Config, Services, &Result) == EFI_WRITE_PROTECTED);
    AssertFactoryClosed(Result); assert(Deletes == 1 && Writes == 0);
    ResetFactoryBoot(); FailReadAt = 2;
    assert(RunSealSecret(Config, Services, &Result) == EFI_DEVICE_ERROR);
    assert(Extends == 0 && !Result.HandoffAllowed && Writes == 1 && Outstanding == 0);
    Variable = ValidRecord; VariableExists = TRUE;
    ResetBoot(); FailExtendAt = 1;
    assert(EFI_ERROR(RunUnlocker(Config, Services, &Result)));
    assert(!Result.HandoffAllowed && Extends == 1 && Unseals == 0 && LocateCalls == 0);
    ResetBoot(); FailExtendAt = 2;
    assert(RunUnlocker(Config, Services, &Result) == EFI_TIMEOUT);
    assert(!Result.HandoffAllowed && Extends == 2 && Outstanding == 0);
    ResetBoot(); FailExtendAt = 2;
    assert(BootSecurityEntry(RunUnlocker, Config) == EFI_SECURITY_VIOLATION && HandoffBlocks == 1);
    assert(Extends == 2 && Outstanding == 0);
    ResetBoot(); SecureBootEnabled = FALSE; DeleteStatus = EFI_WRITE_PROTECTED;
    assert(BootSecurityEntry(RunUnlocker, Config) == EFI_SECURITY_VIOLATION && HandoffBlocks == 1);
    assert(Deletes == 1 && Extends == 2 && Outstanding == 0);
    ResetBoot(); Locked = MbrPending = FALSE;
    assert(BootSecurityEntry(RunUnlocker, Config) == EFI_SUCCESS && HandoffBlocks == 0);
    assert(Extends == 2 && Outstanding == 0);
    ResetBoot(); CurrentPcr[0] ^= 1;
    assert(EFI_ERROR(RunUnlocker(Config, Services, &Result)));
    assert(!Result.HandoffAllowed && Extends == 0 && LocateCalls == 0);
    ResetBoot(); FailReadAt = 2;
    assert(RunUnlocker(Config, Services, &Result) == EFI_DEVICE_ERROR);
    AssertClosed(Result); assert(LocateCalls == 0);
    ResetBoot(); CorruptPcrReadAt = 3;
    assert(RunUnlocker(Config, Services, &Result) == EFI_SECURITY_VIOLATION);
    assert(!Result.HandoffAllowed && Extends == 2 && Outstanding == 0);
    for (unsigned Mutation = 0; Mutation < 512; Mutation++) {
        Variable = ValidRecord; VariableExists = TRUE; ResetBoot();
        Variable[Mutation % Variable.size()] ^= (UINT8)(1U << (Mutation % 8));
        assert(EFI_ERROR(RunUnlocker(Config, Services, &Result)));
        AssertClosed(Result);
        assert(Unseals <= 1 && Kdfs == 0 && SscUnlocks == 0);
    }
    puts("PASS: factory forward seal at C without Extend/Unseal, write/read-back; next-boot SSC and ATA unlock.");
    puts("PASS: missing variable, SecureBoot-off deletion/failure, multiple controllers/namespaces, no fallback.");
    puts("PASS: algorithm callback failures, auth/storage failures, already-unlocked skip; all known-B paths close.");
    puts("PASS: one-shot Extend, timeout/unknown PCR fail closed; allocation cleanup under ASan/UBSan.");
    puts("PASS: 512 TPMBlob mutations rejected by format/PCR checks or TPM mock; secrets wiped before handoff.");
    return 0;
}
