/** @file
  Standalone C++ migration of ProofOfConcept/TPMOps/TpmSeal.c.
  PCR-only sealing: one caller-selected SHA256 PCR (0..23) plus Unseal.
  TPM command encoding and retry rules follow the PoC. Records use TPMWRAP3.
  No PCR writes, persistent handles, TPM NV indexes, or UEFI variable writes.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "TpmOps-Migrate.h"

extern "C" {
#include <IndustryStandard/Tpm20.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiBootServicesTableLib.h>
}

namespace {
constexpr UINTN Sha256Size = 32;
constexpr UINTN HeaderSize = 10;
constexpr UINTN PasswordAuthFixedSize = 9;
constexpr UINTN PublicAuthPolicyOffset = 12;
constexpr UINT32 PolicyObjectAttributes = BIT1 | BIT4; // fixedTPM | fixedParent

// Same RSA-2048/AES128-CFB/SHA256 owner storage template as the PoC.
CONST UINT8 ParentPublic[] = {
    0x00,0x1A, 0x00,0x01, 0x00,0x0B, 0x00,0x03,0x04,0x72, 0x00,0x00,
    0x00,0x06, 0x00,0x80, 0x00,0x43, 0x00,0x10, 0x08,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00
};
}

TCG2TPMProtoMigrate::TCG2TPMProtoMigrate() {
    _ClearCommBody();
}

TCG2TPMProtoMigrate::~TCG2TPMProtoMigrate() {
    Wipe(&_comm_body, sizeof(_comm_body));
}

VOID TCG2TPMProtoMigrate::Wipe(IN OUT VOID *Data, IN UINTN Size) {
    volatile UINT8 *Byte = (volatile UINT8 *)Data;
    if (Byte != NULL) {
        while (Size-- != 0) {
            *Byte++ = 0;
        }
    }
}

VOID TCG2TPMProtoMigrate::_ClearCommBody(VOID) {
    Wipe(&_comm_body, sizeof(_comm_body));
}

// ---------- Wire encoding / response decoding ----------
// Raw integer reads require the caller to have checked the available size.
UINT16 TCG2TPMProtoMigrate::_ReadU16BE(IN CONST UINT8 *Data) {
    return (UINT16)(((UINT16)Data[0] << 8) | Data[1]);
}

UINT32 TCG2TPMProtoMigrate::_ReadU32BE(IN CONST UINT8 *Data) {
    return ((UINT32)Data[0] << 24) | ((UINT32)Data[1] << 16) |
           ((UINT32)Data[2] << 8) | Data[3];
}

BOOLEAN TCG2TPMProtoMigrate::_SendAddBytes(IN CONST VOID *Data, IN UINTN Size) {
    if (Size > _comm_body.SizeSend - _comm_body.PosSend) {
        return FALSE;
    }
    // NULL with zero bytes is valid, e.g. empty object authorization.
    if (Size != 0) {
        CopyMem(_comm_body.Send + _comm_body.PosSend, Data, Size);
    }
    _comm_body.PosSend += Size;
    return TRUE;
}

BOOLEAN TCG2TPMProtoMigrate::_SendAddU16BE(IN UINT16 Value) {
    UINT8 Bytes[2] = { (UINT8)(Value >> 8), (UINT8)Value };
    return _SendAddBytes(Bytes, sizeof(Bytes));
}

BOOLEAN TCG2TPMProtoMigrate::_SendAddU32BE(IN UINT32 Value) {
    UINT8 Bytes[4] = {
        (UINT8)(Value >> 24), (UINT8)(Value >> 16), (UINT8)(Value >> 8), (UINT8)Value
    };
    return _SendAddBytes(Bytes, sizeof(Bytes));
}

BOOLEAN TCG2TPMProtoMigrate::_RespReadBytes(
    IN OUT TPM_RESPONSE_READER *Reader, IN UINTN Size, OUT CONST UINT8 **Data
) {
    if (Size > Reader->Length - Reader->Offset) {
        return FALSE;
    }
    if (Data != NULL) {
        *Data = Reader->Data + Reader->Offset;
    }
    Reader->Offset += Size;
    return TRUE;
}

BOOLEAN TCG2TPMProtoMigrate::_RespReadU32BE(
    IN OUT TPM_RESPONSE_READER *Reader, OUT UINT32 *Value
) {
    CONST UINT8 *Data;
    if (!_RespReadBytes(Reader, 4, &Data)) {
        return FALSE;
    }
    *Value = _ReadU32BE(Data);
    return TRUE;
}

BOOLEAN TCG2TPMProtoMigrate::_RespReadTpm2B(
    IN OUT TPM_RESPONSE_READER *Reader, OUT UINT8 *Output,
    IN UINTN Capacity, OUT UINT16 *OutputSize
) {
    CONST UINT8 *Start;
    UINTN Length;
    if (!_RespReadBytes(Reader, 2, &Start)) {
        return FALSE;
    }
    Length = _ReadU16BE(Start);
    if (!_RespReadBytes(Reader, Length, NULL)) {
        return FALSE;
    }
    if (Output != NULL) {
        if (Length + 2 > Capacity) {
            return FALSE;
        }
        CopyMem(Output, Start, Length + 2);
    }
    if (OutputSize != NULL) {
        *OutputSize = (UINT16)(Length + 2);
    }
    return TRUE;
}

BOOLEAN TCG2TPMProtoMigrate::_BeginCommand(IN UINT32 CommandCode, IN BOOLEAN HasAuth) {
    Wipe(_comm_body.Send, sizeof(_comm_body.Send));
    Wipe(_comm_body.Resp, sizeof(_comm_body.Resp));
    _comm_body.PosSend = 0;
    return _SendAddU16BE(HasAuth ? TPM_ST_SESSIONS : TPM_ST_NO_SESSIONS) &&
           _SendAddU32BE(0) && // commandSize patched before SubmitCommand
           _SendAddU32BE(CommandCode);
}

// This authorizes parent/hierarchy operations only, never child Unseal.
BOOLEAN TCG2TPMProtoMigrate::_SendAddEmptyParentAuthorization(VOID) {
    UINT8 Attributes = 0;
    return _SendAddU32BE((UINT32)PasswordAuthFixedSize) &&
           _SendAddU32BE(TPM_RS_PW) &&
           _SendAddU16BE(0) && // nonce
           _SendAddBytes(&Attributes, 1) &&
           _SendAddU16BE(0); // empty parent/hierarchy password
}

EFI_STATUS TCG2TPMProtoMigrate::_SubmitCommand(
    IN BOOLEAN IsAuthPolicy, OUT UINT32 *Handle, OUT TPM_RESPONSE_READER *Parameters
) {
    EFI_STATUS Status;
    TPM_RESPONSE_READER Header;
    TPM_RESPONSE_READER Auth;
    UINTN Length;
    UINT32 ParameterSize;
    CONST UINT8 *Attributes;
    UINT32 CommandSize = (UINT32)_comm_body.PosSend;
    BOOLEAN HasAuth = _ReadU16BE(_comm_body.Send) == TPM_ST_SESSIONS;
    UINTN Attempt;
    UINT16 NonceSize;

    if ((CommandSize < HeaderSize) || (CommandSize > _comm_body.SizeSend)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    _comm_body.Send[2] = (UINT8)(CommandSize >> 24);
    _comm_body.Send[3] = (UINT8)(CommandSize >> 16);
    _comm_body.Send[4] = (UINT8)(CommandSize >> 8);
    _comm_body.Send[5] = (UINT8)CommandSize;

    // Retry only explicit TPM busy warnings, never auth/PCR/transport errors.
    for (Attempt = 0; Attempt < 50; Attempt++) {
        Wipe(_comm_body.Resp, sizeof(_comm_body.Resp));
        *_comm_body.TpmRc = MAX_UINT32;
        Status = _comm_body.Tcg2->SubmitCommand(
            _comm_body.Tcg2, CommandSize, _comm_body.Send,
            (UINT32)_comm_body.SizeResp, _comm_body.Resp
        );
        if (EFI_ERROR(Status)) {
            return Status;
        }
        if (Status != EFI_SUCCESS) {
            return EFI_DEVICE_ERROR;
        }
        Length = _ReadU32BE(_comm_body.Resp + 2);
        if ((Length < HeaderSize) || (Length > _comm_body.SizeResp)) {
            return EFI_COMPROMISED_DATA;
        }
        *_comm_body.TpmRc = _ReadU32BE(_comm_body.Resp + 6);
        if ((*_comm_body.TpmRc != TPM_RC_RETRY) &&
            (*_comm_body.TpmRc != TPM_RC_YIELDED) &&
            (*_comm_body.TpmRc != TPM_RC_TESTING)) {
            break;
        }
        if (Attempt + 1 == 50) {
            return EFI_NOT_READY;
        }
        Status = gBS->Stall(100000);
        if (EFI_ERROR(Status)) {
            return Status;
        }
    }
    if (*_comm_body.TpmRc != TPM_RC_SUCCESS) {
        return EFI_DEVICE_ERROR;
    }
    if (_ReadU16BE(_comm_body.Resp) != (HasAuth ? TPM_ST_SESSIONS : TPM_ST_NO_SESSIONS)) {
        return EFI_COMPROMISED_DATA;
    }

    Header = TPM_RESPONSE_READER{ _comm_body.Resp, Length, HeaderSize };
    if (Handle != NULL) {
        if (!_RespReadU32BE(&Header, Handle)) {
            return EFI_COMPROMISED_DATA;
        }
        if ((*Handle & 0xFF000000U) !=
            (_ReadU32BE(_comm_body.Send + 6) == TPM_CC_StartAuthSession ? 0x03000000U : 0x80000000U)) {
            *Handle = 0;
            return EFI_COMPROMISED_DATA;
        }
    }
    if (HasAuth) {
        if (!_RespReadU32BE(&Header, &ParameterSize) ||
            (ParameterSize > Length - Header.Offset)) {
            return EFI_COMPROMISED_DATA;
        }
        *Parameters = TPM_RESPONSE_READER{ _comm_body.Resp + Header.Offset, ParameterSize, 0 };
        Auth = TPM_RESPONSE_READER{
            _comm_body.Resp + Header.Offset + ParameterSize,
            Length - Header.Offset - ParameterSize, 0
        };
        // Password: empty nonce/HMAC. Plain policy: SHA256 nonce, empty HMAC.
        if (!_RespReadTpm2B(&Auth, NULL, 0, &NonceSize) ||
            (NonceSize != (IsAuthPolicy ? Sha256Size + 2 : 2))) {
            return EFI_COMPROMISED_DATA;
        }
        if (!_RespReadBytes(&Auth, 1, &Attributes) || ((*Attributes & ~1U) != 0) ||
            !_RespReadTpm2B(&Auth, NULL, 0, NULL) ||
            (Auth.Offset != (UINTN)NonceSize + 3) || (Auth.Offset != Auth.Length)) {
            return EFI_COMPROMISED_DATA;
        }
    } else {
        *Parameters = TPM_RESPONSE_READER{
            _comm_body.Resp + Header.Offset, Length - Header.Offset, 0
        };
    }
    return EFI_SUCCESS;
}

EFI_STATUS TCG2TPMProtoMigrate::_Initialize(
    IN EFI_TCG2_PROTOCOL *Tcg2, OUT UINT32 *TpmRc
) {
    EFI_TCG2_BOOT_SERVICE_CAPABILITY Capability;
    EFI_STATUS Status;
    _ClearCommBody();
    if ((Tcg2 == NULL) || (TpmRc == NULL) ||
        (Tcg2->GetCapability == NULL) || (Tcg2->SubmitCommand == NULL)) {
        return EFI_INVALID_PARAMETER;
    }
    *TpmRc = MAX_UINT32;
    ZeroMem(&Capability, sizeof(Capability));
    Capability.Size = sizeof(Capability);
    Status = Tcg2->GetCapability(Tcg2, &Capability);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (!Capability.TPMPresentFlag ||
        (Capability.MaxCommandSize < 512) || (Capability.MaxResponseSize < 512)) {
        return EFI_UNSUPPORTED;
    }
    _comm_body.Tcg2 = Tcg2;
    _comm_body.TpmRc = TpmRc;
    _comm_body.PcrBanks = Capability.ActivePcrBanks;
    _comm_body.SizeSend = MIN((UINTN)Capability.MaxCommandSize, sizeof(_comm_body.Send));
    _comm_body.SizeResp = MIN((UINTN)Capability.MaxResponseSize, sizeof(_comm_body.Resp));
    return EFI_SUCCESS;
}

// ---------- Individual TPM commands ----------
EFI_STATUS TCG2TPMProtoMigrate::_CreateStoragePrimary(
    OUT UINT32 *Handle, OUT UINT8 *Name, OUT UINT16 *NameSize
) {
    EFI_STATUS Status;
    TPM_RESPONSE_READER Parameters;
    if (!_BeginCommand(TPM_CC_CreatePrimary, TRUE) ||
        !_SendAddU32BE(TPM_RH_OWNER) ||
        !_SendAddEmptyParentAuthorization() ||
        !_SendAddU16BE(4) || // inSensitive size
        !_SendAddU16BE(0) || // userAuth
        !_SendAddU16BE(0) || // data
        !_SendAddBytes(ParentPublic, sizeof(ParentPublic)) ||
        !_SendAddU16BE(0) || // outsideInfo
        !_SendAddU32BE(0)) { // creationPCR.count
        return EFI_BAD_BUFFER_SIZE;
    }
    Status = _SubmitCommand(FALSE, Handle, &Parameters);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (!_RespReadTpm2B(&Parameters, NULL, 0, NULL) || // outPublic
        !_RespReadTpm2B(&Parameters, NULL, 0, NULL) || // creationData
        !_RespReadTpm2B(&Parameters, NULL, 0, NULL) || // creationHash
        !_RespReadBytes(&Parameters, 6, NULL) ||     // ticket tag + hierarchy
        !_RespReadTpm2B(&Parameters, NULL, 0, NULL) || // ticket digest
        !_RespReadTpm2B(&Parameters, Name, 68, NameSize) ||
        (Parameters.Offset != Parameters.Length) || (*NameSize != 36) ||
        (_ReadU16BE(Name + 2) != TPM_ALG_SHA256)) {
        return EFI_COMPROMISED_DATA;
    }
    return EFI_SUCCESS;
}

EFI_STATUS TCG2TPMProtoMigrate::_FlushContext(IN UINT32 Handle) {
    TPM_RESPONSE_READER Parameters;
    EFI_STATUS Status;
    UINT32 SavedRc = *_comm_body.TpmRc;
    if (Handle == 0) {
        return EFI_SUCCESS;
    }
    if (!_BeginCommand(TPM_CC_FlushContext, FALSE) || !_SendAddU32BE(Handle)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    Status = _SubmitCommand(FALSE, NULL, &Parameters);
    if (!EFI_ERROR(Status) && (Parameters.Offset != Parameters.Length)) {
        Status = EFI_COMPROMISED_DATA;
    }
    if (SavedRc != TPM_RC_SUCCESS) {
        *_comm_body.TpmRc = SavedRc;
    }
    return Status;
}

BOOLEAN TCG2TPMProtoMigrate::_BlobIsValid(IN CONST TPM_MIGRATE_BLOB *Blob) {
    return (Blob != NULL) && (Blob->PcrIndex < TPM_MIGRATE_PCR_COUNT) && (Blob->NameSize == 36) &&
        (Blob->PublicSize >= 2) && (Blob->PublicSize <= sizeof(Blob->Public)) &&
        (Blob->PrivateSize >= 2) && (Blob->PrivateSize <= sizeof(Blob->Private)) &&
        (_ReadU16BE(Blob->ParentName) + 2 == Blob->NameSize) &&
        (_ReadU16BE(Blob->ParentName + 2) == TPM_ALG_SHA256) &&
        (_ReadU16BE(Blob->Public) + 2 == Blob->PublicSize) &&
        (_ReadU16BE(Blob->Private) + 2 == Blob->PrivateSize);
}

BOOLEAN TCG2TPMProtoMigrate::_BlobHasPcrPolicyTemplate(IN CONST TPM_MIGRATE_BLOB *Blob) {
    // Offsets include the TPM2B_PUBLIC size prefix.
    return _BlobIsValid(Blob) && Blob->PublicSize >= 48 &&
        _ReadU16BE(Blob->Public + 2) == TPM_ALG_KEYEDHASH &&
        _ReadU16BE(Blob->Public + 4) == TPM_ALG_SHA256 &&
        _ReadU32BE(Blob->Public + 6) == PolicyObjectAttributes &&
        _ReadU16BE(Blob->Public + 10) == Sha256Size &&
        _ReadU16BE(Blob->Public + 44) == TPM_ALG_NULL &&
        (UINTN)_ReadU16BE(Blob->Public + 46) + 48 == Blob->PublicSize;
}

EFI_STATUS TCG2TPMProtoMigrate::_GetSessionNonce(OUT UINT8 NonceCaller[32]) {
    EFI_STATUS Status;
    TPM_RESPONSE_READER Parameters;
    UINT8 RandomResponse[Sha256Size + 2] = {};
    UINT16 ResponseSize;
    UINTN Filled = 0;
    // Require forward progress even when GetRandom returns fewer bytes.
    while (Filled < Sha256Size) {
        if (!_BeginCommand(TPM_CC_GetRandom, FALSE) ||
            !_SendAddU16BE((UINT16)(Sha256Size - Filled))) {
            Status = EFI_BAD_BUFFER_SIZE;
            goto Done;
        }
        Status = _SubmitCommand(FALSE, NULL, &Parameters);
        if (EFI_ERROR(Status)) {
            goto Done;
        }
        if (!_RespReadTpm2B(&Parameters, RandomResponse, sizeof(RandomResponse), &ResponseSize) ||
            (Parameters.Offset != Parameters.Length) || (ResponseSize <= 2) ||
            ((UINTN)(ResponseSize - 2) > Sha256Size - Filled)) {
            Status = EFI_COMPROMISED_DATA;
            goto Done;
        }
        CopyMem(NonceCaller + Filled, RandomResponse + 2, ResponseSize - 2);
        Filled += ResponseSize - 2;
    }
    Status = EFI_SUCCESS;
Done:
    Wipe(RandomResponse, sizeof(RandomResponse));
    return Status;
}

EFI_STATUS TCG2TPMProtoMigrate::_StartPolicySession(
    IN UINT8 SessionType, IN CONST UINT8 NonceCaller[32], OUT UINT32 *SessionHandle
) {
    EFI_STATUS Status;
    TPM_RESPONSE_READER Parameters;
    UINT16 NonceTpmSize;
    if (!_BeginCommand(TPM_CC_StartAuthSession, FALSE) ||
        !_SendAddU32BE(TPM_RH_NULL) || // tpmKey: unsalted
        !_SendAddU32BE(TPM_RH_NULL) || // bind: unbound
        !_SendAddU16BE(Sha256Size) ||
        !_SendAddBytes(NonceCaller, Sha256Size) ||
        !_SendAddU16BE(0) || // encryptedSalt
        !_SendAddBytes(&SessionType, 1) ||
        !_SendAddU16BE(TPM_ALG_NULL) || // no parameter encryption
        !_SendAddU16BE(TPM_ALG_SHA256)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    Status = _SubmitCommand(FALSE, SessionHandle, &Parameters);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (!_RespReadTpm2B(&Parameters, NULL, 0, &NonceTpmSize) ||
        (NonceTpmSize != Sha256Size + 2) || (Parameters.Offset != Parameters.Length)) {
        return EFI_COMPROMISED_DATA;
    }
    return EFI_SUCCESS;
}

EFI_STATUS TCG2TPMProtoMigrate::_PolicyCurrentPcr(IN UINT32 SessionHandle, IN UINT32 PcrIndex) {
    EFI_STATUS Status;
    TPM_RESPONSE_READER Parameters;
    UINT8 PcrBitmap[3] = {};
    UINT8 BitmapSize = sizeof(PcrBitmap);
    if (PcrIndex >= TPM_MIGRATE_PCR_COUNT) {
        return EFI_INVALID_PARAMETER;
    }
    PcrBitmap[PcrIndex / 8] = (UINT8)(1U << (PcrIndex % 8));
    if (!_BeginCommand(TPM_CC_PolicyPCR, FALSE) ||
        !_SendAddU32BE(SessionHandle) ||
        !_SendAddU16BE(0) || // TPM computes CURRENT selected PCR composite
        !_SendAddU32BE(1) || // TPML_PCR_SELECTION.count
        !_SendAddU16BE(TPM_ALG_SHA256) ||
        !_SendAddBytes(&BitmapSize, 1) ||
        !_SendAddBytes(PcrBitmap, sizeof(PcrBitmap))) {
        return EFI_BAD_BUFFER_SIZE;
    }
    Status = _SubmitCommand(FALSE, NULL, &Parameters);
    if (!EFI_ERROR(Status) && (Parameters.Offset != Parameters.Length)) {
        return EFI_COMPROMISED_DATA;
    }
    return Status;
}

EFI_STATUS TCG2TPMProtoMigrate::_PolicyAllowUnseal(IN UINT32 SessionHandle) {
    EFI_STATUS Status;
    TPM_RESPONSE_READER Parameters;
    if (!_BeginCommand(TPM_CC_PolicyCommandCode, FALSE) ||
        !_SendAddU32BE(SessionHandle) || !_SendAddU32BE(TPM_CC_Unseal)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    Status = _SubmitCommand(FALSE, NULL, &Parameters);
    if (!EFI_ERROR(Status) && (Parameters.Offset != Parameters.Length)) {
        return EFI_COMPROMISED_DATA;
    }
    return Status;
}

EFI_STATUS TCG2TPMProtoMigrate::_PolicyReadDigest(
    IN UINT32 SessionHandle, OUT UINT8 PolicyDigest[32]
) {
    EFI_STATUS Status;
    TPM_RESPONSE_READER Parameters;
    CONST UINT8 *DigestBytes;
    if (!_BeginCommand(TPM_CC_PolicyGetDigest, FALSE) || !_SendAddU32BE(SessionHandle)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    Status = _SubmitCommand(FALSE, NULL, &Parameters);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (!_RespReadBytes(&Parameters, 2, &DigestBytes) ||
        (_ReadU16BE(DigestBytes) != Sha256Size) ||
        !_RespReadBytes(&Parameters, Sha256Size, &DigestBytes) ||
        (Parameters.Offset != Parameters.Length)) {
        return EFI_COMPROMISED_DATA;
    }
    CopyMem(PolicyDigest, DigestBytes, Sha256Size);
    return EFI_SUCCESS;
}

// ---------- Policy orchestration ----------
// Caller must FlushContext(SessionHandle), including on partial failure.
EFI_STATUS TCG2TPMProtoMigrate::_BuildPcrPolicy(
    IN UINT8 SessionType, IN UINT32 PcrIndex,
    OUT UINT32 *SessionHandle, OUT UINT8 PolicyDigest[32]
) {
    EFI_STATUS Status;
    UINT8 NonceCaller[Sha256Size] = {};
    if ((_comm_body.PcrBanks & EFI_TCG2_BOOT_HASH_ALG_SHA256) == 0) {
        return EFI_UNSUPPORTED;
    }
    Status = _GetSessionNonce(NonceCaller);
    if (!EFI_ERROR(Status)) {
        Status = _StartPolicySession(SessionType, NonceCaller, SessionHandle);
    }
    Wipe(NonceCaller, sizeof(NonceCaller));
    if (EFI_ERROR(Status)) {
        return Status;
    }
    Status = _PolicyCurrentPcr(*SessionHandle, PcrIndex);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    Status = _PolicyAllowUnseal(*SessionHandle);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    return _PolicyReadDigest(*SessionHandle, PolicyDigest);
}

// ---------- Sealed-object commands ----------
EFI_STATUS TCG2TPMProtoMigrate::_CreateSealedData(
    IN UINT32 ParentHandle, IN CONST UINT8 *Secret, IN UINTN SecretSize,
    IN CONST UINT8 PolicyDigest[32], IN OUT TPM_MIGRATE_BLOB *Blob
) {
    EFI_STATUS Status;
    TPM_RESPONSE_READER Parameters;
    if (!_BeginCommand(TPM_CC_Create, TRUE) ||
        !_SendAddU32BE(ParentHandle) ||
        !_SendAddEmptyParentAuthorization() ||
        // TPM2B_SENSITIVE_CREATE: userAuth TPM2B + data TPM2B.
        !_SendAddU16BE((UINT16)(4 + SecretSize)) ||
        !_SendAddU16BE(0) || // child userAuth is empty; password auth is disabled
        !_SendAddU16BE((UINT16)SecretSize) ||
        !_SendAddBytes(Secret, SecretSize)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    if (!_SendAddU16BE(46) || // following TPMT_PUBLIC size
        !_SendAddU16BE(TPM_ALG_KEYEDHASH) ||
        !_SendAddU16BE(TPM_ALG_SHA256) ||
        !_SendAddU32BE(PolicyObjectAttributes) || // no userWithAuth bypass
        !_SendAddU16BE(Sha256Size) ||
        !_SendAddBytes(PolicyDigest, Sha256Size) ||
        !_SendAddU16BE(TPM_ALG_NULL) || // keyedHash scheme
        !_SendAddU16BE(0)) { // unique
        return EFI_BAD_BUFFER_SIZE;
    }
    // Creation evidence PCR selection is NOT the object's release authPolicy.
    if (!_SendAddU16BE(0) || !_SendAddU32BE(0)) { // outsideInfo, creationPCR.count
        return EFI_BAD_BUFFER_SIZE;
    }
    Status = _SubmitCommand(FALSE, NULL, &Parameters);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (!_RespReadTpm2B(&Parameters, Blob->Private, sizeof(Blob->Private), &Blob->PrivateSize) ||
        !_RespReadTpm2B(&Parameters, Blob->Public, sizeof(Blob->Public), &Blob->PublicSize) ||
        !_RespReadTpm2B(&Parameters, NULL, 0, NULL) || // creationData
        !_RespReadTpm2B(&Parameters, NULL, 0, NULL) || // creationHash
        !_RespReadBytes(&Parameters, 6, NULL) ||     // ticket tag + hierarchy
        !_RespReadTpm2B(&Parameters, NULL, 0, NULL) || // ticket digest
        (Parameters.Offset != Parameters.Length) || !_BlobIsValid(Blob)) {
        return EFI_COMPROMISED_DATA;
    }
    if (!_BlobHasPcrPolicyTemplate(Blob) ||
        CompareMem(Blob->Public + PublicAuthPolicyOffset, PolicyDigest, Sha256Size) != 0) {
        return EFI_COMPROMISED_DATA;
    }
    return EFI_SUCCESS;
}

EFI_STATUS TCG2TPMProtoMigrate::_LoadSealedData(
    IN UINT32 ParentHandle, IN CONST TPM_MIGRATE_BLOB *Blob, OUT UINT32 *ObjectHandle
) {
    EFI_STATUS Status;
    TPM_RESPONSE_READER Parameters;
    if (!_BeginCommand(TPM_CC_Load, TRUE) ||
        !_SendAddU32BE(ParentHandle) ||
        !_SendAddEmptyParentAuthorization() ||
        !_SendAddBytes(Blob->Private, Blob->PrivateSize) ||
        !_SendAddBytes(Blob->Public, Blob->PublicSize)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    Status = _SubmitCommand(FALSE, ObjectHandle, &Parameters);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (!_RespReadTpm2B(&Parameters, NULL, 0, NULL) || // loaded object's Name
        (Parameters.Offset != Parameters.Length)) {
        return EFI_COMPROMISED_DATA;
    }
    return EFI_SUCCESS;
}

EFI_STATUS TCG2TPMProtoMigrate::_UnsealData(
    IN UINT32 ObjectHandle, IN UINT32 PolicySession,
    OUT UINT8 *Secret, IN UINTN Capacity, OUT UINTN *SecretSize
) {
    EFI_STATUS Status;
    TPM_RESPONSE_READER Parameters;
    CONST UINT8 *Data;
    UINTN Size;
    UINT8 SessionAttributes = 1; // continueSession; caller explicitly flushes
    if (PolicySession == 0) {
        return EFI_INVALID_PARAMETER;
    }
    if (!_BeginCommand(TPM_CC_Unseal, TRUE) || !_SendAddU32BE(ObjectHandle)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    if (!_SendAddU32BE(9) || // auth size: handle4 + nonceSize2 + attrs1 + hmacSize2
        !_SendAddU32BE(PolicySession) ||
        !_SendAddU16BE(0) ||
        !_SendAddBytes(&SessionAttributes, 1) ||
        !_SendAddU16BE(0)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    Status = _SubmitCommand(TRUE, NULL, &Parameters);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (!_RespReadBytes(&Parameters, 2, &Data)) {
        return EFI_COMPROMISED_DATA;
    }
    Size = _ReadU16BE(Data);
    if ((Size == 0) || (Size > TPM_MIGRATE_SECRET_MAX) ||
        !_RespReadBytes(&Parameters, Size, &Data) ||
        (Parameters.Offset != Parameters.Length)) {
        return EFI_COMPROMISED_DATA;
    }
    if (Size > Capacity) {
        *SecretSize = Size;
        return EFI_BUFFER_TOO_SMALL;
    }
    CopyMem(Secret, Data, Size);
    *SecretSize = Size;
    return EFI_SUCCESS;
}

// ---------- Wrap / Unwrap orchestration (no wire encoding here) ----------
EFI_STATUS TCG2TPMProtoMigrate::Wrap(
    IN EFI_TCG2_PROTOCOL *Tcg2, IN CONST UINT8 *Secret, IN UINTN SecretSize,
    IN UINT32 PcrIndex, OUT TPM_MIGRATE_BLOB *Blob, OUT UINT32 *TpmRc
) {
    EFI_STATUS Status;
    EFI_STATUS Cleanup;
    UINT32 ParentHandle = 0;
    UINT32 TrialSession = 0;
    UINT8 PolicyDigest[Sha256Size] = {};
    if ((Blob == NULL) || (Secret == NULL) || (SecretSize == 0) ||
        (SecretSize > TPM_MIGRATE_SECRET_MAX) || (PcrIndex >= TPM_MIGRATE_PCR_COUNT)) {
        return EFI_INVALID_PARAMETER;
    }
    ZeroMem(Blob, sizeof(*Blob));
    Blob->PcrIndex = PcrIndex;
    Status = _Initialize(Tcg2, TpmRc);
    if (EFI_ERROR(Status)) {
        return Status;
    }

    // 1. Trial session calculates the release policy; then discard the session.
    Status = _BuildPcrPolicy(TPM_SE_TRIAL, PcrIndex, &TrialSession, PolicyDigest);
    Cleanup = _FlushContext(TrialSession);
    if (!EFI_ERROR(Status)) {
        Status = Cleanup;
    }
    if (EFI_ERROR(Status)) {
        goto Done;
    }
    // 2. Create deterministic storage parent and retain its Name.
    Status = _CreateStoragePrimary(&ParentHandle, Blob->ParentName, &Blob->NameSize);
    if (EFI_ERROR(Status)) {
        goto Done;
    }
    // 3. Create returns blobs, not a loaded child handle.
    Status = _CreateSealedData(ParentHandle, Secret, SecretSize, PolicyDigest, Blob);
Done:
    // 4. Only the parent remains; all locally owned resources are cleaned up.
    Cleanup = _FlushContext(ParentHandle);
    if (!EFI_ERROR(Status)) {
        Status = Cleanup;
    }
    _ClearCommBody();
    Wipe(PolicyDigest, sizeof(PolicyDigest));
    if (EFI_ERROR(Status)) {
        Wipe(Blob, sizeof(*Blob));
    }
    return Status;
}

EFI_STATUS TCG2TPMProtoMigrate::Unwrap(
    IN EFI_TCG2_PROTOCOL *Tcg2, IN CONST TPM_MIGRATE_BLOB *Blob,
    IN UINT32 PcrIndex, OUT UINT8 *Secret,
    IN OUT UINTN *SecretSize, OUT UINT32 *TpmRc
) {
    EFI_STATUS Status;
    EFI_STATUS Cleanup;
    UINT32 ParentHandle = 0;
    UINT32 ObjectHandle = 0;
    UINT32 PolicySession = 0;
    UINT8 PolicyDigest[Sha256Size] = {};
    UINT8 ParentName[68];
    UINT16 ParentNameSize = 0;
    UINTN Capacity;
    if (!_BlobHasPcrPolicyTemplate(Blob) ||
        (PcrIndex >= TPM_MIGRATE_PCR_COUNT) || (Blob->PcrIndex != PcrIndex) ||
        (Secret == NULL) || (SecretSize == NULL)) {
        return EFI_INVALID_PARAMETER;
    }
    Capacity = *SecretSize;
    *SecretSize = 0;
    Wipe(Secret, Capacity);
    Status = _Initialize(Tcg2, TpmRc);
    if (EFI_ERROR(Status)) {
        return Status;
    }

    // 1. Recreate and check the parent.
    Status = _CreateStoragePrimary(&ParentHandle, ParentName, &ParentNameSize);
    if (EFI_ERROR(Status)) {
        goto Done;
    }
    if ((ParentNameSize != Blob->NameSize) ||
        (CompareMem(ParentName, Blob->ParentName, ParentNameSize) != 0)) {
        Status = EFI_SECURITY_VIOLATION;
        goto Done;
    }
    // 2. Load protected child blobs; this does not return plaintext.
    Status = _LoadSealedData(ParentHandle, Blob, &ObjectHandle);
    if (EFI_ERROR(Status)) {
        goto Done;
    }
    // 3. A real policy session must satisfy the same selected-PCR + Unseal policy.
    Status = _BuildPcrPolicy(TPM_SE_POLICY, PcrIndex, &PolicySession, PolicyDigest);
    if (EFI_ERROR(Status)) {
        goto Done;
    }
    if (CompareMem(PolicyDigest, Blob->Public + PublicAuthPolicyOffset, Sha256Size) != 0) {
        Status = EFI_SECURITY_VIOLATION; // no Unseal, reseal or password fallback
        goto Done;
    }
    // 4. TPM still enforces authPolicy itself during Unseal.
    Status = _UnsealData(ObjectHandle, PolicySession, Secret, Capacity, SecretSize);
Done:
    // 5. Attempt every cleanup, retaining the first error.
    Cleanup = _FlushContext(PolicySession);
    if (!EFI_ERROR(Status)) {
        Status = Cleanup;
    }
    Cleanup = _FlushContext(ObjectHandle);
    if (!EFI_ERROR(Status)) {
        Status = Cleanup;
    }
    Cleanup = _FlushContext(ParentHandle);
    if (!EFI_ERROR(Status)) {
        Status = Cleanup;
    }
    _ClearCommBody();
    Wipe(PolicyDigest, sizeof(PolicyDigest));
    if (EFI_ERROR(Status)) {
        Wipe(Secret, Capacity);
        if (Status != EFI_BUFFER_TOO_SMALL) {
            *SecretSize = 0;
        }
    }
    return Status;
}

// ---------- Application record codec: LE, not TPM wire format ----------
UINT32 TCG2TPMProtoMigrate::_RecordReadU32LE(IN CONST UINT8 *Data) {
    return Data[0] | ((UINT32)Data[1] << 8) |
           ((UINT32)Data[2] << 16) | ((UINT32)Data[3] << 24);
}

VOID TCG2TPMProtoMigrate::_RecordWriteU32LE(OUT UINT8 *Data, IN UINT32 Value) {
    Data[0] = (UINT8)Value;
    Data[1] = (UINT8)(Value >> 8);
    Data[2] = (UINT8)(Value >> 16);
    Data[3] = (UINT8)(Value >> 24);
}

EFI_STATUS TCG2TPMProtoMigrate::Encode(
    IN CONST TPM_MIGRATE_BLOB *Blob, OUT UINT8 *Data, IN OUT UINTN *Size
) {
    UINTN Needed;
    if (!_BlobHasPcrPolicyTemplate(Blob) || (Size == NULL)) {
        return EFI_INVALID_PARAMETER;
    }
    Needed = TPM_MIGRATE_HEADER_SIZE + Blob->NameSize + Blob->PublicSize + Blob->PrivateSize;
    if ((Data == NULL) || (*Size < Needed)) {
        *Size = Needed;
        return EFI_BUFFER_TOO_SMALL;
    }
    ZeroMem(Data, Needed);
    CopyMem(Data, "TPMWRAP3", 8);
    _RecordWriteU32LE(Data + 8, 3);
    _RecordWriteU32LE(Data + 12, TPM_MIGRATE_HEADER_SIZE);
    _RecordWriteU32LE(Data + 16, 2); // policy-only
    _RecordWriteU32LE(Data + 20, 1); // parent template ID
    _RecordWriteU32LE(Data + 24, Blob->NameSize);
    _RecordWriteU32LE(Data + 28, Blob->PublicSize);
    _RecordWriteU32LE(Data + 32, Blob->PrivateSize);
    _RecordWriteU32LE(Data + 36, Blob->PcrIndex);
    CopyMem(Data + TPM_MIGRATE_HEADER_SIZE, Blob->ParentName, Blob->NameSize);
    CopyMem(Data + TPM_MIGRATE_HEADER_SIZE + Blob->NameSize, Blob->Public, Blob->PublicSize);
    CopyMem(Data + TPM_MIGRATE_HEADER_SIZE + Blob->NameSize + Blob->PublicSize, Blob->Private, Blob->PrivateSize);
    *Size = Needed;
    return EFI_SUCCESS;
}

EFI_STATUS TCG2TPMProtoMigrate::Decode(
    IN CONST UINT8 *Data, IN UINTN Size, OUT TPM_MIGRATE_BLOB *Blob
) {
    UINT32 Name;
    UINT32 Public;
    UINT32 Private;
    BOOLEAN LegacyPcr0;
    if ((Data == NULL) || (Blob == NULL)) {
        return EFI_INVALID_PARAMETER;
    }
    ZeroMem(Blob, sizeof(*Blob));
    LegacyPcr0 = Size >= TPM_MIGRATE_HEADER_SIZE && CompareMem(Data, "TPMWRAP2", 8) == 0;
    if ((Size < TPM_MIGRATE_HEADER_SIZE) || (Size > TPM_MIGRATE_BLOB_MAX) ||
        (CompareMem(Data, LegacyPcr0 ? "TPMWRAP2" : "TPMWRAP3", 8) != 0) ||
        (_RecordReadU32LE(Data + 8) != (LegacyPcr0 ? 2U : 3U)) ||
        (_RecordReadU32LE(Data + 12) != TPM_MIGRATE_HEADER_SIZE) ||
        (_RecordReadU32LE(Data + 16) != 2) ||
        (_RecordReadU32LE(Data + 20) != 1) ||
        (LegacyPcr0 && (_RecordReadU32LE(Data + 36) != 0))) {
        return EFI_COMPROMISED_DATA;
    }
    Name = _RecordReadU32LE(Data + 24);
    Public = _RecordReadU32LE(Data + 28);
    Private = _RecordReadU32LE(Data + 32);
    if ((Name != 36) || (Public < 2) || (Public > sizeof(Blob->Public)) ||
        (Private < 2) || (Private > sizeof(Blob->Private)) ||
        (Size != TPM_MIGRATE_HEADER_SIZE + Name + Public + Private)) {
        return EFI_COMPROMISED_DATA;
    }
    Blob->NameSize = (UINT16)Name;
    Blob->PublicSize = (UINT16)Public;
    Blob->PrivateSize = (UINT16)Private;
    Blob->PcrIndex = LegacyPcr0 ? 0 : _RecordReadU32LE(Data + 36);
    CopyMem(Blob->ParentName, Data + TPM_MIGRATE_HEADER_SIZE, Name);
    CopyMem(Blob->Public, Data + TPM_MIGRATE_HEADER_SIZE + Name, Public);
    CopyMem(Blob->Private, Data + TPM_MIGRATE_HEADER_SIZE + Name + Public, Private);
    return _BlobHasPcrPolicyTemplate(Blob) ?
        EFI_SUCCESS : EFI_COMPROMISED_DATA;
}
