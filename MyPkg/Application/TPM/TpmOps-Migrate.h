/** @file
  Standalone C++ migration of ProofOfConcept/TPMOps/TpmSeal.c.
  Does not depend on TPMComm, TPMOperation, or the PoC directory.
  Cherry-pick just this header and TpmOps-Migrate.cpp.
  INF: add both files to [Sources], MdePkg/MdePkg.dec to [Packages],
  BaseMemoryLib and UefiBootServicesTableLib to [LibraryClasses], and use
  module-local CXX_FLAGS: -std=c++17 -ffreestanding -fno-exceptions -fno-rtti.

  PCR-only API: Wrap/Unwrap take a single SHA256 PCR index (0..23).
  No object-password authorization or password fallback is exposed.
  Records use TPMWRAP3: the PCR index is stored at header offset 36.
  Decode also accepts old TPMWRAP2 (PCR0 only), but rejects password records.
  Create a local TCG2TPMProtoMigrate Tpm; pass the located TCG2 protocol to
  Wrap/Unwrap. No new/delete or global constructor support is required.
  Callers own input buffers and persisted records; these methods never
  locate protocols, write UEFI variables, or print the secret.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef TPM_OPS_MIGRATE_H_
#define TPM_OPS_MIGRATE_H_

extern "C" {
#include <Uefi.h>
#include <Protocol/Tcg2Protocol.h>
}

#define TPM_MIGRATE_SECRET_MAX   128
#define TPM_MIGRATE_BLOB_MAX     2200
#define TPM_MIGRATE_HEADER_SIZE  40
#define TPM_MIGRATE_PCR_COUNT    24

// Public/Private/ParentName include their TPM2B two-byte size prefixes.
// Serialize with Encode(), not sizeof(TPM_MIGRATE_BLOB).
typedef struct {
    UINT32 PcrIndex;
    UINT16 NameSize;
    UINT16 PublicSize;
    UINT16 PrivateSize;
    UINT8 ParentName[68];
    UINT8 Public[1024];
    UINT8 Private[1024];
} TPM_MIGRATE_BLOB;

// Different name from your in-progress TCG2TPMProto, so both can coexist.
// One instance is for sequential calls only, before ExitBootServices.
class TCG2TPMProtoMigrate {
public:
    TCG2TPMProtoMigrate();
    ~TCG2TPMProtoMigrate();

    TCG2TPMProtoMigrate(const TCG2TPMProtoMigrate&) = delete;
    TCG2TPMProtoMigrate& operator=(const TCG2TPMProtoMigrate&) = delete;

    // SHA256 bank, one PCR. Parent/owner authorization remains empty.
    // Unwrap requires the same index as Blob.PcrIndex, otherwise it rejects
    // before communicating with the TPM. No PCR Extend/Reset is performed.
    EFI_STATUS Wrap(
        IN EFI_TCG2_PROTOCOL *Tcg2, IN CONST UINT8 *Secret, IN UINTN SecretSize,
        IN UINT32 PcrIndex,
        OUT TPM_MIGRATE_BLOB *Blob, OUT UINT32 *TpmRc
    );
    EFI_STATUS Unwrap(
        IN EFI_TCG2_PROTOCOL *Tcg2, IN CONST TPM_MIGRATE_BLOB *Blob,
        IN UINT32 PcrIndex,
        OUT UINT8 *Secret, IN OUT UINTN *SecretSize, OUT UINT32 *TpmRc
    );
    static EFI_STATUS Encode(IN CONST TPM_MIGRATE_BLOB *Blob, OUT UINT8 *Data, IN OUT UINTN *Size);
    static EFI_STATUS Decode(IN CONST UINT8 *Data, IN UINTN Size, OUT TPM_MIGRATE_BLOB *Blob);
    static VOID Wipe(IN OUT VOID *Data, IN UINTN Size);

private:
    struct TPM_COMM_BODY {
        EFI_TCG2_PROTOCOL *Tcg2;
        UINT32 *TpmRc;
        UINT32 PcrBanks;
        UINTN PosSend;
        UINTN SizeSend;
        UINTN SizeResp;
        UINT8 Send[4096];
        UINT8 Resp[4096];
    };

    // A read-only section of Resp. Every read explicitly returns success.
    struct TPM_RESPONSE_READER {
        CONST UINT8 *Data;
        UINTN Length;
        UINTN Offset;
    };

    TPM_COMM_BODY _comm_body;

    VOID _ClearCommBody(VOID);
    EFI_STATUS _Initialize(IN EFI_TCG2_PROTOCOL *Tcg2, OUT UINT32 *TpmRc);
    BOOLEAN _SendAddU16BE(IN UINT16 Value);
    BOOLEAN _SendAddU32BE(IN UINT32 Value);
    BOOLEAN _SendAddBytes(IN CONST VOID *Data, IN UINTN Size);
    BOOLEAN _BeginCommand(IN UINT32 CommandCode, IN BOOLEAN HasAuth);
    BOOLEAN _SendAddEmptyParentAuthorization(VOID);
    EFI_STATUS _SubmitCommand(
        IN BOOLEAN IsAuthPolicy, OUT UINT32 *Handle, OUT TPM_RESPONSE_READER *Parameters
    );

    static UINT16 _ReadU16BE(IN CONST UINT8 *Data);
    static UINT32 _ReadU32BE(IN CONST UINT8 *Data);
    static BOOLEAN _RespReadBytes(
        IN OUT TPM_RESPONSE_READER *Reader, IN UINTN Size, OUT CONST UINT8 **Data
    );
    static BOOLEAN _RespReadU32BE(IN OUT TPM_RESPONSE_READER *Reader, OUT UINT32 *Value);
    // OutputSize includes the two-byte prefix, just like the source PoC.
    static BOOLEAN _RespReadTpm2B(
        IN OUT TPM_RESPONSE_READER *Reader, OUT UINT8 *Output,
        IN UINTN Capacity, OUT UINT16 *OutputSize
    );

    EFI_STATUS _CreateStoragePrimary(OUT UINT32 *Handle, OUT UINT8 *Name, OUT UINT16 *NameSize);
    EFI_STATUS _FlushContext(IN UINT32 Handle);
    EFI_STATUS _GetSessionNonce(OUT UINT8 NonceCaller[32]);
    EFI_STATUS _StartPolicySession(
        IN UINT8 SessionType, IN CONST UINT8 NonceCaller[32], OUT UINT32 *SessionHandle
    );
    EFI_STATUS _PolicyCurrentPcr(IN UINT32 SessionHandle, IN UINT32 PcrIndex);
    EFI_STATUS _PolicyAllowUnseal(IN UINT32 SessionHandle);
    EFI_STATUS _PolicyReadDigest(IN UINT32 SessionHandle, OUT UINT8 PolicyDigest[32]);
    EFI_STATUS _BuildPcrPolicy(
        IN UINT8 SessionType, IN UINT32 PcrIndex,
        OUT UINT32 *SessionHandle, OUT UINT8 PolicyDigest[32]
    );
    EFI_STATUS _CreateSealedData(
        IN UINT32 ParentHandle, IN CONST UINT8 *Secret, IN UINTN SecretSize,
        IN CONST UINT8 PolicyDigest[32], IN OUT TPM_MIGRATE_BLOB *Blob
    );
    EFI_STATUS _LoadSealedData(
        IN UINT32 ParentHandle, IN CONST TPM_MIGRATE_BLOB *Blob, OUT UINT32 *ObjectHandle
    );
    EFI_STATUS _UnsealData(
        IN UINT32 ObjectHandle, IN UINT32 PolicySession,
        OUT UINT8 *Secret, IN UINTN Capacity, OUT UINTN *SecretSize
    );
    static BOOLEAN _BlobIsValid(IN CONST TPM_MIGRATE_BLOB *Blob);
    static BOOLEAN _BlobHasPcrPolicyTemplate(IN CONST TPM_MIGRATE_BLOB *Blob);
    static UINT32 _RecordReadU32LE(IN CONST UINT8 *Data);
    static VOID _RecordWriteU32LE(OUT UINT8 *Data, IN UINT32 Value);
};

#endif // TPM_OPS_MIGRATE_H_
