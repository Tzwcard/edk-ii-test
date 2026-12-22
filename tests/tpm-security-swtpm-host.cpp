// Test-only transport for a private Unix-domain swtpm socket; never /dev/tpm.
#include "../MyPkg/Application/TPM/TPMSecurity.h"
extern "C" {
#include <IndustryStandard/Tpm20.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiBootServicesTableLib.h>
}
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstring>

static int Socket = -1;
static unsigned Calls, Creates, Unseals, Extends, Flushes, FailFlushCountdown;
static UINT32 Banks = EFI_TCG2_BOOT_HASH_ALG_SHA256;
static EFI_BOOT_SERVICES Services = {};
EFI_BOOT_SERVICES *gBS = &Services;
VOID *EFIAPI ZeroMem(VOID *Data, UINTN Size) { return memset(Data, 0, Size); }
VOID *EFIAPI CopyMem(VOID *To, CONST VOID *From, UINTN Size) { return memcpy(To, From, Size); }
INTN EFIAPI CompareMem(CONST VOID *Left, CONST VOID *Right, UINTN Size) { return memcmp(Left, Right, Size); }
static UINT32 Read32(CONST UINT8 *Data) {
    return ((UINT32)Data[0] << 24) | ((UINT32)Data[1] << 16) | ((UINT32)Data[2] << 8) | Data[3];
}
static EFI_STATUS EFIAPI Stall(UINTN Delay) { usleep(Delay); return EFI_SUCCESS; }
static EFI_STATUS EFIAPI Capability(EFI_TCG2_PROTOCOL *, EFI_TCG2_BOOT_SERVICE_CAPABILITY *Cap) {
    Cap->TPMPresentFlag = TRUE; Cap->MaxCommandSize = Cap->MaxResponseSize = 4096;
    Cap->ActivePcrBanks = Banks; return EFI_SUCCESS;
}
static bool Transfer(void *Data, size_t Size, bool Sending) {
    unsigned char *Byte = (unsigned char *)Data;
    while (Size != 0) {
        ssize_t Done = Sending ? send(Socket, Byte, Size, MSG_NOSIGNAL) : recv(Socket, Byte, Size, 0);
        if (Done <= 0) { return false; }
        Byte += Done; Size -= (size_t)Done;
    }
    return true;
}
static EFI_STATUS EFIAPI Submit(
    EFI_TCG2_PROTOCOL *, UINT32 Size, UINT8 *Command, UINT32 Capacity, UINT8 *Response
) {
    Calls++;
    UINT32 Code = Read32(Command + 6);
    if (Code == TPM_CC_Create) { Creates++; }
    if (Code == TPM_CC_Unseal) { Unseals++; }
    if (Code == TPM_CC_PCR_Extend) { Extends++; }
    if (Code == TPM_CC_FlushContext) { Flushes++; }
    if (!Transfer(Command, Size, true) || !Transfer(Response, 10, false)) { return EFI_DEVICE_ERROR; }
    UINT32 Length = Read32(Response + 2);
    if (Length < 10 || Length > Capacity || !Transfer(Response + 10, Length - 10, false)) {
        return EFI_DEVICE_ERROR;
    }
    // Test-only ambiguous transport failure AFTER swtpm consumed the command.
    if (Code == TPM_CC_FlushContext && FailFlushCountdown != 0 && --FailFlushCountdown == 0) {
        return EFI_TIMEOUT;
    }
    return EFI_SUCCESS;
}
static EFI_TCG2_PROTOCOL Protocol = {};

extern "C" int HostConnect(const char *Path) {
    if (Socket != -1) { close(Socket); Socket = -1; }
    sockaddr_un Address = {};
    Address.sun_family = AF_UNIX;
    if (strlen(Path) >= sizeof(Address.sun_path)) { return 0; }
    strcpy(Address.sun_path, Path);
    Socket = socket(AF_UNIX, SOCK_STREAM, 0);
    if (Socket == -1 || connect(Socket, (sockaddr *)&Address, sizeof(Address)) != 0) { return 0; }
    timeval Timeout = { 10, 0 };
    setsockopt(Socket, SOL_SOCKET, SO_RCVTIMEO, &Timeout, sizeof(Timeout));
    setsockopt(Socket, SOL_SOCKET, SO_SNDTIMEO, &Timeout, sizeof(Timeout));
    Services.Stall = Stall; Protocol.GetCapability = Capability; Protocol.SubmitCommand = Submit;
    return 1;
}
extern "C" void HostDisconnect() {
    if (Socket != -1) { close(Socket); Socket = -1; }
}
extern "C" unsigned HostCalls() { return Calls; }
extern "C" unsigned HostCreates() { return Creates; }
extern "C" unsigned HostUnseals() { return Unseals; }
extern "C" unsigned HostExtends() { return Extends; }
extern "C" unsigned HostFlushes() { return Flushes; }
extern "C" void HostFailFlushAfter(unsigned Count) { FailFlushCountdown = Count; }
extern "C" void HostBanks(UINT32 Value) { Banks = Value; }
extern "C" UINT64 HostReadPcr(UINT32 Index, UINT8 *Digest, UINT32 *Rc) {
    TPMCommand Command;
    return Command.ReadPcr(&Protocol, Index, Digest, Rc);
}
extern "C" UINT64 HostExtendPcr(UINT32 Index, CONST UINT8 *Digest, UINT32 *Rc) {
    TPMCommand Command;
    return Command.ExtendPcr(&Protocol, Index, Digest, Rc);
}
extern "C" UINT64 HostSeal(
    UINT32 Mask, CONST UINT8 *Secret, UINTN SecretSize, UINT8 *Record, UINTN *RecordSize, UINT32 *Rc
) {
    TPMSecurity Tpm;
    TPM_SEALED_BLOB Blob = {};
    EFI_STATUS Status = Tpm.Seal(&Protocol, Secret, SecretSize, TPM_SHA256_SELECTION{Mask}, &Blob, Rc);
    if (Status == EFI_SUCCESS) { Status = TPMBlob::Encode(&Blob, Record, RecordSize); }
    ZeroMem(&Blob, sizeof(Blob));
    return Status;
}
extern "C" UINT64 HostUnseal(
    UINT32 Mask, CONST UINT8 *Record, UINTN RecordSize, UINT8 *Secret, UINTN *SecretSize, UINT32 *Rc
) {
    TPMSecurity Tpm;
    TPM_SEALED_BLOB Blob = {};
    EFI_STATUS Status = TPMBlob::Decode(Record, RecordSize, &Blob);
    if (Status == EFI_SUCCESS) {
        Status = Tpm.Unseal(&Protocol, &Blob, TPM_SHA256_SELECTION{Mask}, Secret, SecretSize, Rc);
    } else {
        ZeroMem(Secret, *SecretSize); *SecretSize = 0; *Rc = MAX_UINT32;
    }
    ZeroMem(&Blob, sizeof(Blob));
    return Status;
}

extern "C" UINT64 HostSealForPcrDigest(
    UINT32 Mask, CONST UINT8 *Secret, UINTN SecretSize, CONST UINT8 *PcrDigest,
    UINT8 *Record, UINTN *RecordSize, UINT32 *Rc
) {
    TPMSecurity Tpm;
    TPM_SEALED_BLOB Blob = {};
    EFI_STATUS Status = Tpm.SealForPcrDigest(
        &Protocol, Secret, SecretSize, TPM_SHA256_SELECTION{Mask}, PcrDigest, &Blob, Rc);
    if (Status == EFI_SUCCESS) { Status = TPMBlob::Encode(&Blob, Record, RecordSize); }
    ZeroMem(&Blob, sizeof(Blob));
    return Status;
}
