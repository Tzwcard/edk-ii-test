/** @file
  使用 PolicyPCR + PolicyCommandCode(Unseal) 策略及固定模板的 Owner 存储父对象。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "TPMSecurity.h"
#include "../Util/ValueAccess.h"
extern "C" {
#include <IndustryStandard/Tpm20.h>
#include <Library/BaseMemoryLib.h>
}

namespace {
constexpr UINTN Sha256Size = TPM_SHA256_DIGEST_SIZE;
constexpr UINTN PublicAuthPolicyOffset = 12;
constexpr UINT16 StorageParentPublicSize = 26; // TPMT_PUBLIC 长度，不含 TPM2B 长度前缀
constexpr UINT16 StorageParentRsaKeyBits = 2048;
constexpr UINT16 StorageParentAesKeyBits = 128;
constexpr UINT32 StorageParentRsaExponent = 0;    // 0 表示使用默认指数 65537
constexpr UINT32 StorageParentAttributes = BIT1   // fixedTPM：绑定当前 TPM
                                           | BIT4 // fixedParent：固定父对象
                                           | BIT5 // sensitiveDataOrigin：由 TPM 生成密钥材料
                                           | BIT6   // userWithAuth：允许使用授权值认证
                                           | BIT10  // noDA：不参与字典攻击防护计数
                                           | BIT16  // restricted：限制用途
                                           | BIT17; // decrypt：作为解密/存储父对象
} // namespace

BOOLEAN TPMSecurity::_SendStorageParentPublic() {
    // TPM2B_PUBLIC：长度前缀 + TPMT_PUBLIC，逐字段按大端序写入。
    // 参数联合体按 type=RSA、symmetric.algorithm=AES、scheme=NULL 的分支编码。
    return _SendAddU16BE(StorageParentPublicSize)    // size
           && _SendAddU16BE(TPM_ALG_RSA)             // publicArea.type：RSA
           && _SendAddU16BE(TPM_ALG_SHA256)          // publicArea.nameAlg：Name 使用 SHA256
           && _SendAddU32BE(StorageParentAttributes) // publicArea.objectAttributes
           && _SendAddU16BE(0)                       // publicArea.authPolicy.size：无策略摘要
           && _SendAddU16BE(TPM_ALG_AES)             // parameters.rsaDetail.symmetric.algorithm
           && _SendAddU16BE(StorageParentAesKeyBits) // symmetric.keyBits.aes：128 位
           && _SendAddU16BE(TPM_ALG_CFB)             // symmetric.mode.aes：CFB 模式
           && _SendAddU16BE(TPM_ALG_NULL) // parameters.rsaDetail.scheme：无 RSA 签名/加密方案
           && _SendAddU16BE(StorageParentRsaKeyBits)  // parameters.rsaDetail.keyBits：2048 位
           && _SendAddU32BE(StorageParentRsaExponent) // parameters.rsaDetail.exponent
           && _SendAddU16BE(0); // unique.rsa.size：不提供额外的 RSA unique 输入
}

BOOLEAN TPMSecurity::_SelectionIsValid(IN UINT32 Mask) {
    return Mask != 0 && (Mask & ~TPM_SHA256_PCR_MASK_ALL) == 0;
}

EFI_STATUS
TPMSecurity::_CreateStoragePrimary(OUT UINT32 *Handle, OUT UINT8 *Name, OUT UINT16 *NameSize) {
    VALUE_READER Parameters;
    if (!_BeginCommand(TPM_CC_CreatePrimary, TRUE) || !_SendAddU32BE(TPM_RH_OWNER)
        || !_SendAddEmptyPasswordAuthorization() || !_SendAddU16BE(4) || !_SendAddU16BE(0)
        || !_SendAddU16BE(0) || !_SendStorageParentPublic() || !_SendAddU16BE(0)
        || !_SendAddU32BE(0)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    EFI_STATUS Status = _SubmitCommand(FALSE, Handle, &Parameters);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (!_RespReadTpm2B(&Parameters, NULL, 0, NULL) || !_RespReadTpm2B(&Parameters, NULL, 0, NULL)
        || !_RespReadTpm2B(&Parameters, NULL, 0, NULL) || !ReadBytes(&Parameters, 6, NULL)
        || !_RespReadTpm2B(&Parameters, NULL, 0, NULL)
        || !_RespReadTpm2B(&Parameters, Name, 68, NameSize)
        || Parameters.Offset != Parameters.Length || *NameSize != 36
        || GetBe16(Name + 2) != TPM_ALG_SHA256) {
        return EFI_COMPROMISED_DATA;
    }
    return EFI_SUCCESS;
}

EFI_STATUS TPMSecurity::_FlushContext(IN UINT32 Handle) {
    if (Handle == 0) {
        return EFI_SUCCESS;
    }
    UINT32 SavedRc = *_comm_body.TpmRc;
    VALUE_READER Parameters;
    if (!_BeginCommand(TPM_CC_FlushContext, FALSE) || !_SendAddU32BE(Handle)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    EFI_STATUS Status = _SubmitCommand(FALSE, NULL, &Parameters);
    if (Status == EFI_SUCCESS && Parameters.Offset != Parameters.Length) {
        Status = EFI_COMPROMISED_DATA;
    }
    if (SavedRc != TPM_RC_SUCCESS) {
        *_comm_body.TpmRc = SavedRc;
    }
    return Status;
}

EFI_STATUS TPMSecurity::_GetSessionNonce(OUT UINT8 NonceCaller[32]) {
    UINT8 RandomResponse[Sha256Size + 2] = {};
    UINTN Filled = 0;
    EFI_STATUS Status = EFI_SUCCESS;
    while (Filled < Sha256Size) {
        VALUE_READER Parameters;
        UINT16 ResponseSize;
        if (!_BeginCommand(TPM_CC_GetRandom, FALSE)
            || !_SendAddU16BE((UINT16)(Sha256Size - Filled))) {
            Status = EFI_BAD_BUFFER_SIZE;
            break;
        }
        Status = _SubmitCommand(FALSE, NULL, &Parameters);
        if (EFI_ERROR(Status)) {
            break;
        }
        if (!_RespReadTpm2B(&Parameters, RandomResponse, sizeof(RandomResponse), &ResponseSize)
            || Parameters.Offset != Parameters.Length || ResponseSize <= 2
            || (UINTN)(ResponseSize - 2) > Sha256Size - Filled) {
            Status = EFI_COMPROMISED_DATA;
            break;
        }
        CopyMem(NonceCaller + Filled, RandomResponse + 2, ResponseSize - 2);
        Filled += ResponseSize - 2;
    }
    ZeroMem(RandomResponse, sizeof(RandomResponse));
    return Status;
}

EFI_STATUS TPMSecurity::_StartPolicySession(
    IN UINT8 SessionType, IN CONST UINT8 NonceCaller[32], OUT UINT32 *SessionHandle) {
    VALUE_READER Parameters;
    UINT16 NonceTpmSize;
    if (!_BeginCommand(TPM_CC_StartAuthSession, FALSE) || !_SendAddU32BE(TPM_RH_NULL)
        || !_SendAddU32BE(TPM_RH_NULL) || !_SendAddU16BE(Sha256Size)
        || !_SendAddBytes(NonceCaller, Sha256Size) || !_SendAddU16BE(0)
        || !_SendAddBytes(&SessionType, 1) || !_SendAddU16BE(TPM_ALG_NULL)
        || !_SendAddU16BE(TPM_ALG_SHA256)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    EFI_STATUS Status = _SubmitCommand(FALSE, SessionHandle, &Parameters);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (!_RespReadTpm2B(&Parameters, NULL, 0, &NonceTpmSize) || NonceTpmSize != Sha256Size + 2
        || Parameters.Offset != Parameters.Length) {
        return EFI_COMPROMISED_DATA;
    }
    return EFI_SUCCESS;
}

EFI_STATUS TPMSecurity::_PolicyPcrs(
    IN UINT32 SessionHandle, IN UINT32 Mask, IN CONST UINT8 *ExpectedPcrDigest) {
    if (!_SelectionIsValid(Mask)) {
        return EFI_INVALID_PARAMETER;
    }
    UINT8 Bitmap[3] = {(UINT8)Mask, (UINT8)(Mask >> 8), (UINT8)(Mask >> 16)};
    UINT8 BitmapSize = sizeof(Bitmap);
    VALUE_READER Parameters;
    if (!_BeginCommand(TPM_CC_PolicyPCR, FALSE)
        || !_SendAddU32BE(SessionHandle)
        // 空摘要表示使用当前 PCR；trial session 可指定预期的组合摘要。
        || !_SendAddU16BE(ExpectedPcrDigest != NULL ? Sha256Size : 0)
        || !_SendAddBytes(ExpectedPcrDigest, ExpectedPcrDigest != NULL ? Sha256Size : 0)
        || !_SendAddU32BE(1) || !_SendAddU16BE(TPM_ALG_SHA256) || !_SendAddBytes(&BitmapSize, 1)
        || !_SendAddBytes(Bitmap, sizeof(Bitmap))) {
        return EFI_BAD_BUFFER_SIZE;
    }
    EFI_STATUS Status = _SubmitCommand(FALSE, NULL, &Parameters);
    return Status == EFI_SUCCESS && Parameters.Offset != Parameters.Length ? EFI_COMPROMISED_DATA
                                                                           : Status;
}

EFI_STATUS TPMSecurity::_PolicyAllowUnseal(IN UINT32 SessionHandle) {
    VALUE_READER Parameters;
    if (!_BeginCommand(TPM_CC_PolicyCommandCode, FALSE) || !_SendAddU32BE(SessionHandle)
        || !_SendAddU32BE(TPM_CC_Unseal)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    EFI_STATUS Status = _SubmitCommand(FALSE, NULL, &Parameters);
    return Status == EFI_SUCCESS && Parameters.Offset != Parameters.Length ? EFI_COMPROMISED_DATA
                                                                           : Status;
}

EFI_STATUS TPMSecurity::_PolicyReadDigest(IN UINT32 SessionHandle, OUT UINT8 PolicyDigest[32]) {
    VALUE_READER Parameters;
    CONST UINT8 *Bytes;
    if (!_BeginCommand(TPM_CC_PolicyGetDigest, FALSE) || !_SendAddU32BE(SessionHandle)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    EFI_STATUS Status = _SubmitCommand(FALSE, NULL, &Parameters);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (!ReadBytes(&Parameters, 2, &Bytes) || GetBe16(Bytes) != Sha256Size
        || !ReadBytes(&Parameters, Sha256Size, &Bytes) || Parameters.Offset != Parameters.Length) {
        return EFI_COMPROMISED_DATA;
    }
    CopyMem(PolicyDigest, Bytes, Sha256Size);
    return EFI_SUCCESS;
}

EFI_STATUS TPMSecurity::_BuildPcrPolicy(
    IN UINT8 SessionType,
    IN UINT32 Mask,
    OUT UINT32 *SessionHandle,
    OUT UINT8 PolicyDigest[32],
    IN CONST UINT8 *ExpectedPcrDigest) {
    if (ExpectedPcrDigest != NULL && SessionType != TPM_SE_TRIAL) {
        return EFI_INVALID_PARAMETER;
    }
    if ((_comm_body.PcrBanks & EFI_TCG2_BOOT_HASH_ALG_SHA256) == 0) {
        return EFI_UNSUPPORTED;
    }
    UINT8 NonceCaller[Sha256Size] = {};
    EFI_STATUS Status = _GetSessionNonce(NonceCaller);
    if (Status == EFI_SUCCESS) {
        Status = _StartPolicySession(SessionType, NonceCaller, SessionHandle);
    }
    ZeroMem(NonceCaller, sizeof(NonceCaller));
    if (EFI_ERROR(Status)) {
        return Status;
    }
    Status = _PolicyPcrs(*SessionHandle, Mask, ExpectedPcrDigest);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    Status = _PolicyAllowUnseal(*SessionHandle);
    return EFI_ERROR(Status) ? Status : _PolicyReadDigest(*SessionHandle, PolicyDigest);
}

EFI_STATUS TPMSecurity::_CreateSealedData(
    IN UINT32 ParentHandle,
    IN CONST UINT8 *Secret,
    IN UINTN SecretSize,
    IN CONST UINT8 PolicyDigest[32],
    IN OUT TPM_SEALED_BLOB *Blob) {
    VALUE_READER Parameters;
    if (!_BeginCommand(TPM_CC_Create, TRUE) || !_SendAddU32BE(ParentHandle)
        || !_SendAddEmptyPasswordAuthorization() || !_SendAddU16BE((UINT16)(4 + SecretSize))
        || !_SendAddU16BE(0) || !_SendAddU16BE((UINT16)SecretSize)
        || !_SendAddBytes(Secret, SecretSize) || !_SendAddU16BE(46)
        || !_SendAddU16BE(TPM_ALG_KEYEDHASH) || !_SendAddU16BE(TPM_ALG_SHA256)
        || !_SendAddU32BE(TPM_SEALED_OBJECT_ATTRIBUTES) || !_SendAddU16BE(Sha256Size)
        || !_SendAddBytes(PolicyDigest, Sha256Size) || !_SendAddU16BE(TPM_ALG_NULL)
        || !_SendAddU16BE(0) || !_SendAddU16BE(0) || !_SendAddU32BE(0)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    EFI_STATUS Status = _SubmitCommand(FALSE, NULL, &Parameters);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (!_RespReadTpm2B(&Parameters, Blob->Private, sizeof(Blob->Private), &Blob->PrivateSize)
        || !_RespReadTpm2B(&Parameters, Blob->Public, sizeof(Blob->Public), &Blob->PublicSize)
        || !_RespReadTpm2B(&Parameters, NULL, 0, NULL)
        || !_RespReadTpm2B(&Parameters, NULL, 0, NULL) || !ReadBytes(&Parameters, 6, NULL)
        || !_RespReadTpm2B(&Parameters, NULL, 0, NULL) || Parameters.Offset != Parameters.Length
        || !TPMBlob::IsValid(Blob)
        || CompareMem(Blob->Public + PublicAuthPolicyOffset, PolicyDigest, Sha256Size) != 0) {
        return EFI_COMPROMISED_DATA;
    }
    return EFI_SUCCESS;
}

EFI_STATUS TPMSecurity::_LoadSealedData(
    IN UINT32 ParentHandle, IN CONST TPM_SEALED_BLOB *Blob, OUT UINT32 *ObjectHandle) {
    VALUE_READER Parameters;
    if (!_BeginCommand(TPM_CC_Load, TRUE) || !_SendAddU32BE(ParentHandle)
        || !_SendAddEmptyPasswordAuthorization() || !_SendAddBytes(Blob->Private, Blob->PrivateSize)
        || !_SendAddBytes(Blob->Public, Blob->PublicSize)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    EFI_STATUS Status = _SubmitCommand(FALSE, ObjectHandle, &Parameters);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    return !_RespReadTpm2B(&Parameters, NULL, 0, NULL) || Parameters.Offset != Parameters.Length
               ? EFI_COMPROMISED_DATA
               : EFI_SUCCESS;
}

EFI_STATUS TPMSecurity::_UnsealData(
    IN UINT32 ObjectHandle,
    IN UINT32 PolicySession,
    OUT UINT8 *Secret,
    IN UINTN Capacity,
    OUT UINTN *SecretSize) {
    if (PolicySession == 0) {
        return EFI_INVALID_PARAMETER;
    }
    UINT8 SessionAttributes = 1; // continueSession：保留会话，退出时显式 Flush
    VALUE_READER Parameters;
    if (!_BeginCommand(TPM_CC_Unseal, TRUE) || !_SendAddU32BE(ObjectHandle) || !_SendAddU32BE(9)
        || !_SendAddU32BE(PolicySession) || !_SendAddU16BE(0)
        || !_SendAddBytes(&SessionAttributes, 1) || !_SendAddU16BE(0)) {
        return EFI_BAD_BUFFER_SIZE;
    }
    EFI_STATUS Status = _SubmitCommand(TRUE, NULL, &Parameters);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    CONST UINT8 *Data;
    if (!ReadBytes(&Parameters, 2, &Data)) {
        return EFI_COMPROMISED_DATA;
    }
    UINTN Size = GetBe16(Data);
    if (Size == 0 || Size > TPM_SECRET_MAX || !ReadBytes(&Parameters, Size, &Data)
        || Parameters.Offset != Parameters.Length) {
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

EFI_STATUS TPMSecurity::Seal(
    IN EFI_TCG2_PROTOCOL *Tcg2,
    IN CONST UINT8 *Secret,
    IN UINTN SecretSize,
    IN TPM_SHA256_SELECTION Selection,
    OUT TPM_SEALED_BLOB *Blob,
    OUT UINT32 *TpmRc) {
    return _Seal(Tcg2, Secret, SecretSize, Selection, NULL, Blob, TpmRc);
}

EFI_STATUS TPMSecurity::SealForPcrDigest(
    IN EFI_TCG2_PROTOCOL *Tcg2,
    IN CONST UINT8 *Secret,
    IN UINTN SecretSize,
    IN TPM_SHA256_SELECTION Selection,
    IN CONST UINT8 ExpectedPcrDigest[TPM_SHA256_DIGEST_SIZE],
    OUT TPM_SEALED_BLOB *Blob,
    OUT UINT32 *TpmRc) {
    if (ExpectedPcrDigest == NULL) {
        if (TpmRc != NULL) {
            *TpmRc = MAX_UINT32;
        }
        if (Blob != NULL) {
            ZeroMem(Blob, sizeof(*Blob));
        }
        return EFI_INVALID_PARAMETER;
    }
    return _Seal(Tcg2, Secret, SecretSize, Selection, ExpectedPcrDigest, Blob, TpmRc);
}

EFI_STATUS TPMSecurity::_Seal(
    IN EFI_TCG2_PROTOCOL *Tcg2,
    IN CONST UINT8 *Secret,
    IN UINTN SecretSize,
    IN TPM_SHA256_SELECTION Selection,
    IN CONST UINT8 *ExpectedPcrDigest,
    OUT TPM_SEALED_BLOB *Blob,
    OUT UINT32 *TpmRc) {
    if (TpmRc != NULL) {
        *TpmRc = MAX_UINT32;
    }
    if (Blob != NULL) {
        ZeroMem(Blob, sizeof(*Blob));
    }
    if (Blob == NULL || Secret == NULL || SecretSize == 0 || SecretSize > TPM_SECRET_MAX
        || !_SelectionIsValid(Selection.Sha256Mask)) {
        return EFI_INVALID_PARAMETER;
    }
    Blob->Sha256PcrMask = Selection.Sha256Mask;
    EFI_STATUS Status = _Initialize(Tcg2, TpmRc);
    if (EFI_ERROR(Status)) {
        ZeroMem(Blob, sizeof(*Blob));
        return Status;
    }
    UINT32 ParentHandle = 0, TrialSession = 0;
    UINT8 PolicyDigest[Sha256Size] = {};
    Status = _BuildPcrPolicy(
        TPM_SE_TRIAL, Selection.Sha256Mask, &TrialSession, PolicyDigest, ExpectedPcrDigest);
    EFI_STATUS Cleanup = _FlushContext(TrialSession);
    if (Status == EFI_SUCCESS) {
        Status = Cleanup;
    }
    if (Status == EFI_SUCCESS) {
        Status = _CreateStoragePrimary(&ParentHandle, Blob->ParentName, &Blob->NameSize);
    }
    if (Status == EFI_SUCCESS) {
        Status = _CreateSealedData(ParentHandle, Secret, SecretSize, PolicyDigest, Blob);
    }
    Cleanup = _FlushContext(ParentHandle);
    if (Status == EFI_SUCCESS) {
        Status = Cleanup;
    }
    _ClearCommBody();
    ZeroMem(PolicyDigest, sizeof(PolicyDigest));
    if (EFI_ERROR(Status)) {
        ZeroMem(Blob, sizeof(*Blob));
    }
    return Status;
}

EFI_STATUS TPMSecurity::Unseal(
    IN EFI_TCG2_PROTOCOL *Tcg2,
    IN CONST TPM_SEALED_BLOB *Blob,
    IN TPM_SHA256_SELECTION Selection,
    OUT UINT8 *Secret,
    IN OUT UINTN *SecretSize,
    OUT UINT32 *TpmRc) {
    if (TpmRc != NULL) {
        *TpmRc = MAX_UINT32;
    }
    UINTN Capacity = SecretSize != NULL ? *SecretSize : 0;
    if (SecretSize != NULL) {
        *SecretSize = 0;
    }
    if (Secret != NULL) {
        ZeroMem(Secret, Capacity);
    }
    if (!TPMBlob::IsValid(Blob) || !_SelectionIsValid(Selection.Sha256Mask)
        || Blob->Sha256PcrMask != Selection.Sha256Mask || Secret == NULL || SecretSize == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    EFI_STATUS Status = _Initialize(Tcg2, TpmRc);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    UINT32 ParentHandle = 0, ObjectHandle = 0, PolicySession = 0;
    UINT8 PolicyDigest[Sha256Size] = {}, ParentName[68] = {};
    UINT16 ParentNameSize = 0;
    Status = _CreateStoragePrimary(&ParentHandle, ParentName, &ParentNameSize);
    if (Status == EFI_SUCCESS
        && (ParentNameSize != Blob->NameSize
            || CompareMem(ParentName, Blob->ParentName, ParentNameSize) != 0)) {
        Status = EFI_SECURITY_VIOLATION;
    }
    if (Status == EFI_SUCCESS) {
        Status = _LoadSealedData(ParentHandle, Blob, &ObjectHandle);
    }
    if (Status == EFI_SUCCESS) {
        Status = _BuildPcrPolicy(TPM_SE_POLICY, Selection.Sha256Mask, &PolicySession, PolicyDigest);
    }
    if (Status == EFI_SUCCESS
        && CompareMem(PolicyDigest, Blob->Public + PublicAuthPolicyOffset, Sha256Size) != 0) {
        Status = EFI_SECURITY_VIOLATION;
    }
    if (Status == EFI_SUCCESS) {
        Status = _UnsealData(ObjectHandle, PolicySession, Secret, Capacity, SecretSize);
    }
    EFI_STATUS Cleanup = _FlushContext(PolicySession);
    if (Status == EFI_SUCCESS) {
        Status = Cleanup;
    }
    Cleanup = _FlushContext(ObjectHandle);
    if (Status == EFI_SUCCESS) {
        Status = Cleanup;
    }
    Cleanup = _FlushContext(ParentHandle);
    if (Status == EFI_SUCCESS) {
        Status = Cleanup;
    }
    _ClearCommBody();
    ZeroMem(PolicyDigest, sizeof(PolicyDigest));
    if (EFI_ERROR(Status)) {
        ZeroMem(Secret, Capacity);
        if (Status != EFI_BUFFER_TOO_SMALL) {
            *SecretSize = 0;
        }
    }
    return Status;
}
