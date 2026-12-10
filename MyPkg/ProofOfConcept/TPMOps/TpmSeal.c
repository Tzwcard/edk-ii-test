/** @file
  TPM2_CreatePrimary/Create/Load/Unseal/FlushContext using TCG2 SubmitCommand.
  All TPM structures are explicitly marshalled in big-endian wire format.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "TpmSeal.h"
#include <IndustryStandard/Tpm20.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiBootServicesTableLib.h>

// Transport owns the buffers. Appending always writes directly to Command;
// there is no second writer object pointing back into the same buffer.
typedef struct {
  EFI_TCG2_PROTOCOL *Tcg2;
  UINT32 *TpmRc;
  UINTN MaxCommand;
  UINTN MaxResponse;
  UINT32 PcrBanks;
  UINT8 Command[4096];
  UINTN CommandLength;
  UINT8 Response[4096];
} TPM_TRANSPORT;

// A read-only view of one response section. Every read returns success/failure;
// there is no hidden sticky error flag to inspect later.
typedef struct {
  CONST UINT8 *Data;
  UINTN Length;
  UINTN Offset;
} TPM_RESPONSE_READER;

#define TPM_SHA256_SIZE                 32
#define TPM_HEADER_SIZE                 10
#define TPM_PASSWORD_AUTH_FIXED_SIZE    9
#define TPM_PUBLIC_AUTH_POLICY_OFFSET   12
#define TPM_POLICY_OBJECT_ATTRIBUTES    (BIT1 | BIT4) // fixedTPM | fixedParent

// Owner RSA-2048 storage primary: fixedTPM|fixedParent|sensitiveDataOrigin|
// userWithAuth|noDA|restricted|decrypt; SHA256 name, AES128-CFB, empty unique.
STATIC CONST UINT8 mParentPublic[] = {
  0x00,0x1A, 0x00,0x01, 0x00,0x0B, 0x00,0x03,0x04,0x72, 0x00,0x00,
  0x00,0x06, 0x00,0x80, 0x00,0x43, 0x00,0x10, 0x08,0x00,
  0x00,0x00,0x00,0x00, 0x00,0x00
};
// KeyedHash sealed object: fixedTPM|fixedParent|userWithAuth. Dictionary attack
// protection stays enabled (noDA is NOT set). No PCR policy is attached.
STATIC CONST UINT8 mSealedPublic[] = {
  0x00,0x0E, 0x00,0x08, 0x00,0x0B, 0x00,0x00,0x00,0x52,
  0x00,0x00, 0x00,0x10, 0x00,0x00
};

VOID
TpmOpsWipe (IN OUT VOID *Data, IN UINTN Size)
{
  volatile UINT8 *Byte = (volatile UINT8 *)Data;
  if (Byte != NULL) {
    while (Size-- != 0) {
      *Byte++ = 0;
    }
  }
}

// Raw integer decoding: callers must have checked the available byte count.
STATIC UINT16 TPMProtoReadU16BE (IN CONST UINT8 *Data)
{
  return (UINT16)(((UINT16)Data[0] << 8) | Data[1]);
}

STATIC UINT32 TPMProtoReadU32BE (IN CONST UINT8 *Data)
{
  return ((UINT32)Data[0] << 24) | ((UINT32)Data[1] << 16) | ((UINT32)Data[2] << 8) | Data[3];
}

STATIC BOOLEAN TPMProtoAddBytes (IN OUT TPM_TRANSPORT *Tpm, IN CONST VOID *Data, IN UINTN Size)
{
  if (Size > Tpm->MaxCommand - Tpm->CommandLength) {
    return FALSE;
  }
  if (Size != 0) {
    CopyMem (Tpm->Command + Tpm->CommandLength, Data, Size);
  }
  Tpm->CommandLength += Size;
  return TRUE;
}

STATIC BOOLEAN TPMProtoAddU16BE (IN OUT TPM_TRANSPORT *Tpm, IN UINT16 Value)
{
  UINT8 Bytes[2] = { (UINT8)(Value >> 8), (UINT8)Value };
  return TPMProtoAddBytes (Tpm, Bytes, sizeof (Bytes));
}

STATIC BOOLEAN TPMProtoAddU32BE (IN OUT TPM_TRANSPORT *Tpm, IN UINT32 Value)
{
  UINT8 Bytes[4] = { (UINT8)(Value >> 24), (UINT8)(Value >> 16), (UINT8)(Value >> 8), (UINT8)Value };
  return TPMProtoAddBytes (Tpm, Bytes, sizeof (Bytes));
}

STATIC BOOLEAN TPMProtoReadBytes (
  IN OUT TPM_RESPONSE_READER *Reader, IN UINTN Size, OUT CONST UINT8 **Data OPTIONAL
  )
{
  if (Size > Reader->Length - Reader->Offset) {
    return FALSE;
  }
  if (Data != NULL) {
    *Data = Reader->Data + Reader->Offset;
  }
  Reader->Offset += Size;
  return TRUE;
}

STATIC BOOLEAN TPMProtoReadNextU32BE (IN OUT TPM_RESPONSE_READER *Reader, OUT UINT32 *Value)
{
  CONST UINT8 *Data;
  if (!TPMProtoReadBytes (Reader, 4, &Data)) {
    return FALSE;
  }
  *Value = TPMProtoReadU32BE (Data);
  return TRUE;
}

// Copy a complete TPM2B, INCLUDING its two-byte length prefix.
// With Output=NULL this only validates/skips the field.
STATIC BOOLEAN TPMProtoReadTpm2B (
  IN OUT TPM_RESPONSE_READER *Reader, OUT UINT8 *Output OPTIONAL, IN UINTN Capacity,
  OUT UINT16 *OutputSize OPTIONAL
  )
{
  CONST UINT8 *Start;
  UINTN Length;
  if (!TPMProtoReadBytes (Reader, 2, &Start)) {
    return FALSE;
  }
  Length = TPMProtoReadU16BE (Start);
  if (!TPMProtoReadBytes (Reader, Length, NULL)) {
    return FALSE;
  }
  if (Output != NULL) {
    if (Length + 2 > Capacity) {
      return FALSE;
    }
    CopyMem (Output, Start, Length + 2);
  }
  if (OutputSize != NULL) {
    *OutputSize = (UINT16)(Length + 2);
  }
  return TRUE;
}

STATIC BOOLEAN TPMProtoBeginCommand (
  IN OUT TPM_TRANSPORT *Tpm, IN UINT32 CommandCode, IN BOOLEAN HasAuthorization
  )
{
  TpmOpsWipe (Tpm->Command, sizeof (Tpm->Command));
  TpmOpsWipe (Tpm->Response, sizeof (Tpm->Response));
  Tpm->CommandLength = 0;
  return TPMProtoAddU16BE (Tpm, HasAuthorization ? TPM_ST_SESSIONS : TPM_ST_NO_SESSIONS) &&
    TPMProtoAddU32BE (Tpm, 0) && // Patched with complete size before submission.
    TPMProtoAddU32BE (Tpm, CommandCode);
}

STATIC BOOLEAN TPMProtoAddPasswordAuthorization (
  IN OUT TPM_TRANSPORT *Tpm, IN CONST UINT8 *Auth OPTIONAL, IN UINTN Size
  )
{
  UINT8 Flags = 0;
  return TPMProtoAddU32BE (Tpm, (UINT32)(TPM_PASSWORD_AUTH_FIXED_SIZE + Size)) &&
    TPMProtoAddU32BE (Tpm, TPM_RS_PW) &&
    TPMProtoAddU16BE (Tpm, 0) && // nonce
    TPMProtoAddBytes (Tpm, &Flags, 1) &&
    TPMProtoAddU16BE (Tpm, (UINT16)Size) &&
    TPMProtoAddBytes (Tpm, Auth, Size);
}

// Submit one complete command, then split the response into handle,
// parameters and authorization. PolicyAuthorization is only TRUE for Unseal.
STATIC EFI_STATUS TPMProtoSubmitCommand (
  IN OUT TPM_TRANSPORT *Tpm, IN BOOLEAN PolicyAuthorization,
  OUT UINT32 *Handle OPTIONAL, OUT TPM_RESPONSE_READER *Parameters
  )
{
  EFI_STATUS Status;
  TPM_RESPONSE_READER Header;
  TPM_RESPONSE_READER Auth;
  UINTN Length;
  UINT32 ParamSize;
  CONST UINT8 *Flags;
  UINT32 CommandSize = (UINT32)Tpm->CommandLength;
  BOOLEAN HasAuthorization = TPMProtoReadU16BE (Tpm->Command) == TPM_ST_SESSIONS;
  UINTN Attempt;
  UINT16 NonceSize;

  if ((CommandSize < TPM_HEADER_SIZE) || (CommandSize > Tpm->MaxCommand)) {
    return EFI_BAD_BUFFER_SIZE;
  }
  Tpm->Command[2] = (UINT8)(CommandSize >> 24);
  Tpm->Command[3] = (UINT8)(CommandSize >> 16);
  Tpm->Command[4] = (UINT8)(CommandSize >> 8);
  Tpm->Command[5] = (UINT8)CommandSize;
  for (Attempt = 0; Attempt < 50; Attempt++) {
    TpmOpsWipe (Tpm->Response, sizeof (Tpm->Response));
    *Tpm->TpmRc = MAX_UINT32;
    Status = Tpm->Tcg2->SubmitCommand (
             Tpm->Tcg2, CommandSize, Tpm->Command, (UINT32)Tpm->MaxResponse, Tpm->Response
             );
    if (EFI_ERROR (Status)) {
      return Status;
    }
    if (Status != EFI_SUCCESS) {
      return EFI_DEVICE_ERROR;
    }
    Length = TPMProtoReadU32BE (Tpm->Response + 2);
    if ((Length < TPM_HEADER_SIZE) || (Length > Tpm->MaxResponse)) {
      return EFI_COMPROMISED_DATA;
    }
    *Tpm->TpmRc = TPMProtoReadU32BE (Tpm->Response + 6);
    // These TPM warnings explicitly request resubmission (e.g. async RSA key
    // generation). NEVER retry bad authorization, lockout, or transport errors.
    if ((*Tpm->TpmRc != TPM_RC_RETRY) && (*Tpm->TpmRc != TPM_RC_YIELDED) && (*Tpm->TpmRc != TPM_RC_TESTING)) {
      break;
    }
    if (Attempt + 1 == 50) { return EFI_NOT_READY; }
    Status = gBS->Stall (100000);
    if (EFI_ERROR (Status)) { return Status; }
  }
  if (*Tpm->TpmRc != TPM_RC_SUCCESS) {
    return EFI_DEVICE_ERROR;
  }
  if (TPMProtoReadU16BE (Tpm->Response) != (HasAuthorization ? TPM_ST_SESSIONS : TPM_ST_NO_SESSIONS)) {
    return EFI_COMPROMISED_DATA;
  }
  Header = (TPM_RESPONSE_READER){ Tpm->Response, Length, TPM_HEADER_SIZE };
  if (Handle != NULL) {
    if (!TPMProtoReadNextU32BE (&Header, Handle)) {
      return EFI_COMPROMISED_DATA;
    }
    if ((*Handle & 0xFF000000U) !=
        (TPMProtoReadU32BE (Tpm->Command + 6) == TPM_CC_StartAuthSession ? 0x03000000U : 0x80000000U)) {
      *Handle = 0;
      return EFI_COMPROMISED_DATA;
    }
  }
  if (HasAuthorization) {
    if (!TPMProtoReadNextU32BE (&Header, &ParamSize) || (ParamSize > Length - Header.Offset)) {
      return EFI_COMPROMISED_DATA;
    }
    *Parameters = (TPM_RESPONSE_READER){ Tpm->Response + Header.Offset, ParamSize, 0 };
    Auth = (TPM_RESPONSE_READER){ Tpm->Response + Header.Offset + ParamSize, Length - Header.Offset - ParamSize, 0 };
    // One response authorization. Plain policy sessions have a SHA256 nonce
    // but no HMAC; password sessions have neither. No encrypted parameters.
    if (!TPMProtoReadTpm2B (&Auth, NULL, 0, &NonceSize) ||
        (NonceSize != (PolicyAuthorization ? TPM_SHA256_SIZE + 2 : 2))) {
      return EFI_COMPROMISED_DATA;
    }
    if (!TPMProtoReadBytes (&Auth, 1, &Flags) || ((*Flags & ~1U) != 0) ||
        !TPMProtoReadTpm2B (&Auth, NULL, 0, NULL) ||
        (Auth.Offset != (UINTN)NonceSize + 3) || (Auth.Offset != Auth.Length))
    {
      return EFI_COMPROMISED_DATA;
    }
  } else {
    *Parameters = (TPM_RESPONSE_READER){ Tpm->Response + Header.Offset, Length - Header.Offset, 0 };
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS TPMProtoInitialize (
  OUT TPM_TRANSPORT *Tpm, IN EFI_TCG2_PROTOCOL *Tcg2, OUT UINT32 *TpmRc
  )
{
  EFI_TCG2_BOOT_SERVICE_CAPABILITY Cap;
  EFI_STATUS Status;
  ZeroMem (Tpm, sizeof (*Tpm));
  if ((Tcg2 == NULL) || (TpmRc == NULL) || (Tcg2->GetCapability == NULL) || (Tcg2->SubmitCommand == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  *TpmRc = MAX_UINT32;
  ZeroMem (&Cap, sizeof (Cap));
  Cap.Size = sizeof (Cap);
  Status = Tcg2->GetCapability (Tcg2, &Cap);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (!Cap.TPMPresentFlag || (Cap.MaxCommandSize < 512) || (Cap.MaxResponseSize < 512)) {
    return EFI_UNSUPPORTED;
  }
  Tpm->Tcg2 = Tcg2;
  Tpm->TpmRc = TpmRc;
  Tpm->MaxCommand = MIN ((UINTN)Cap.MaxCommandSize, sizeof (Tpm->Command));
  Tpm->MaxResponse = MIN ((UINTN)Cap.MaxResponseSize, sizeof (Tpm->Response));
  Tpm->PcrBanks = Cap.ActivePcrBanks;
  return EFI_SUCCESS;
}

// ---------- Individual TPM commands ----------

STATIC EFI_STATUS TPMCreateStoragePrimary (
  IN OUT TPM_TRANSPORT *Tpm, OUT UINT32 *Handle, OUT UINT8 *Name, OUT UINT16 *NameSize
  )
{
  EFI_STATUS Status;
  TPM_RESPONSE_READER Parameters;

  if (!TPMProtoBeginCommand (Tpm, TPM_CC_CreatePrimary, TRUE) ||
      !TPMProtoAddU32BE (Tpm, TPM_RH_OWNER) ||
      !TPMProtoAddPasswordAuthorization (Tpm, NULL, 0) ||
      !TPMProtoAddU16BE (Tpm, 4) || // inSensitive size
      !TPMProtoAddU16BE (Tpm, 0) || // empty userAuth
      !TPMProtoAddU16BE (Tpm, 0) || // empty data
      !TPMProtoAddBytes (Tpm, mParentPublic, sizeof (mParentPublic)) ||
      !TPMProtoAddU16BE (Tpm, 0) || // outsideInfo
      !TPMProtoAddU32BE (Tpm, 0)) { // creationPCR.count
    return EFI_BAD_BUFFER_SIZE;
  }
  Status = TPMProtoSubmitCommand (Tpm, FALSE, Handle, &Parameters);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (!TPMProtoReadTpm2B (&Parameters, NULL, 0, NULL) || // outPublic
      !TPMProtoReadTpm2B (&Parameters, NULL, 0, NULL) || // creationData
      !TPMProtoReadTpm2B (&Parameters, NULL, 0, NULL) || // creationHash
      !TPMProtoReadBytes (&Parameters, 6, NULL) ||     // ticket tag + hierarchy
      !TPMProtoReadTpm2B (&Parameters, NULL, 0, NULL) || // ticket digest
      !TPMProtoReadTpm2B (&Parameters, Name, 68, NameSize) ||
      (Parameters.Offset != Parameters.Length) || (*NameSize != 36) ||
      (TPMProtoReadU16BE (Name + 2) != TPM_ALG_SHA256)) {
    return EFI_COMPROMISED_DATA;
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS TPMFlushContext (IN OUT TPM_TRANSPORT *Tpm, IN UINT32 Handle)
{
  TPM_RESPONSE_READER Parameters;
  EFI_STATUS Status;
  UINT32 SavedRc = *Tpm->TpmRc;
  if (Handle == 0) {
    return EFI_SUCCESS;
  }
  if (!TPMProtoBeginCommand (Tpm, TPM_CC_FlushContext, FALSE) ||
      !TPMProtoAddU32BE (Tpm, Handle)) {
    return EFI_BAD_BUFFER_SIZE;
  }
  Status = TPMProtoSubmitCommand (Tpm, FALSE, NULL, &Parameters);
  if (!EFI_ERROR (Status) && (Parameters.Offset != Parameters.Length)) {
    Status = EFI_COMPROMISED_DATA;
  }
  // Preserve the actual failing command's TPM RC across successful cleanup.
  if (SavedRc != TPM_RC_SUCCESS) {
    *Tpm->TpmRc = SavedRc;
  }
  return Status;
}

STATIC BOOLEAN TPMBlobIsValid (IN CONST TPM_OPS_BLOB *Blob)
{
  return (Blob != NULL) && (Blob->NameSize == 36) &&
    (Blob->PublicSize >= 2) && (Blob->PublicSize <= sizeof (Blob->Public)) &&
    (Blob->PrivateSize >= 2) && (Blob->PrivateSize <= sizeof (Blob->Private)) &&
    (TPMProtoReadU16BE (Blob->ParentName) + 2 == Blob->NameSize) &&
    (TPMProtoReadU16BE (Blob->ParentName + 2) == TPM_ALG_SHA256) &&
    (TPMProtoReadU16BE (Blob->Public) + 2 == Blob->PublicSize) &&
    (TPMProtoReadU16BE (Blob->Private) + 2 == Blob->PrivateSize);
}

STATIC BOOLEAN TPMBlobHasPcr0PolicyTemplate (IN CONST TPM_OPS_BLOB *Blob)
{
  // Offsets include the leading TPM2B_PUBLIC size. Validate the full fixed
  // portion before accessing authPolicy at TPM_PUBLIC_AUTH_POLICY_OFFSET.
  return TPMBlobIsValid (Blob) && Blob->Pcr0 && Blob->PublicSize >= 48 &&
    TPMProtoReadU16BE (Blob->Public + 2) == TPM_ALG_KEYEDHASH &&
    TPMProtoReadU16BE (Blob->Public + 4) == TPM_ALG_SHA256 &&
    TPMProtoReadU32BE (Blob->Public + 6) == TPM_POLICY_OBJECT_ATTRIBUTES &&
    TPMProtoReadU16BE (Blob->Public + 10) == TPM_SHA256_SIZE &&
    TPMProtoReadU16BE (Blob->Public + 44) == TPM_ALG_NULL &&
    (UINTN)TPMProtoReadU16BE (Blob->Public + 46) + 48 == Blob->PublicSize;
}

STATIC EFI_STATUS TPMGetSessionNonce (
  IN OUT TPM_TRANSPORT *Tpm, OUT UINT8 NonceCaller[TPM_SHA256_SIZE]
  )
{
  EFI_STATUS Status;
  TPM_RESPONSE_READER Parameters;
  UINT8 RandomResponse[TPM_SHA256_SIZE + 2] = { 0 };
  UINT16 ResponseSize;
  UINTN Filled = 0;

  // GetRandom can return fewer bytes than requested. Require forward progress;
  // this loop makes at most 32 successful requests.
  while (Filled < TPM_SHA256_SIZE) {
    if (!TPMProtoBeginCommand (Tpm, TPM_CC_GetRandom, FALSE) ||
        !TPMProtoAddU16BE (Tpm, (UINT16)(TPM_SHA256_SIZE - Filled))) {
      Status = EFI_BAD_BUFFER_SIZE;
      goto Done;
    }
    Status = TPMProtoSubmitCommand (Tpm, FALSE, NULL, &Parameters);
    if (EFI_ERROR (Status)) {
      goto Done;
    }
    if (!TPMProtoReadTpm2B (&Parameters, RandomResponse, sizeof (RandomResponse), &ResponseSize) ||
        (Parameters.Offset != Parameters.Length) || (ResponseSize <= 2) ||
        ((UINTN)(ResponseSize - 2) > TPM_SHA256_SIZE - Filled)) {
      Status = EFI_COMPROMISED_DATA;
      goto Done;
    }
    CopyMem (NonceCaller + Filled, RandomResponse + 2, ResponseSize - 2);
    Filled += ResponseSize - 2;
  }
  Status = EFI_SUCCESS;
Done:
  TpmOpsWipe (RandomResponse, sizeof (RandomResponse));
  return Status;
}

STATIC EFI_STATUS TPMStartPolicySession (
  IN OUT TPM_TRANSPORT *Tpm, IN UINT8 SessionType,
  IN CONST UINT8 NonceCaller[TPM_SHA256_SIZE], OUT UINT32 *SessionHandle
  )
{
  EFI_STATUS Status;
  TPM_RESPONSE_READER Parameters;
  UINT16 NonceTpmSize;

  if (!TPMProtoBeginCommand (Tpm, TPM_CC_StartAuthSession, FALSE) ||
      !TPMProtoAddU32BE (Tpm, TPM_RH_NULL) || // tpmKey: unsalted
      !TPMProtoAddU32BE (Tpm, TPM_RH_NULL) || // bind: unbound
      !TPMProtoAddU16BE (Tpm, TPM_SHA256_SIZE) ||
      !TPMProtoAddBytes (Tpm, NonceCaller, TPM_SHA256_SIZE) ||
      !TPMProtoAddU16BE (Tpm, 0) || // encryptedSalt
      !TPMProtoAddBytes (Tpm, &SessionType, 1) ||
      !TPMProtoAddU16BE (Tpm, TPM_ALG_NULL) || // symmetric: no parameter encryption
      !TPMProtoAddU16BE (Tpm, TPM_ALG_SHA256)) {
    return EFI_BAD_BUFFER_SIZE;
  }
  Status = TPMProtoSubmitCommand (Tpm, FALSE, SessionHandle, &Parameters);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (!TPMProtoReadTpm2B (&Parameters, NULL, 0, &NonceTpmSize) ||
      (NonceTpmSize != TPM_SHA256_SIZE + 2) || (Parameters.Offset != Parameters.Length)) {
    return EFI_COMPROMISED_DATA;
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS TPMPolicyCurrentPcr0 (IN OUT TPM_TRANSPORT *Tpm, IN UINT32 SessionHandle)
{
  EFI_STATUS Status;
  TPM_RESPONSE_READER Parameters;
  CONST UINT8 PcrBitmap[] = { 1, 0, 0 };
  UINT8 BitmapSize = sizeof (PcrBitmap);

  if (!TPMProtoBeginCommand (Tpm, TPM_CC_PolicyPCR, FALSE) ||
      !TPMProtoAddU32BE (Tpm, SessionHandle) ||
      !TPMProtoAddU16BE (Tpm, 0) || // empty pcrDigest: TPM computes CURRENT PCR composite
      !TPMProtoAddU32BE (Tpm, 1) || // TPML_PCR_SELECTION.count
      !TPMProtoAddU16BE (Tpm, TPM_ALG_SHA256) ||
      !TPMProtoAddBytes (Tpm, &BitmapSize, 1) ||
      !TPMProtoAddBytes (Tpm, PcrBitmap, sizeof (PcrBitmap))) {
    return EFI_BAD_BUFFER_SIZE;
  }
  Status = TPMProtoSubmitCommand (Tpm, FALSE, NULL, &Parameters);
  if (!EFI_ERROR (Status) && (Parameters.Offset != Parameters.Length)) {
    return EFI_COMPROMISED_DATA;
  }
  return Status;
}

STATIC EFI_STATUS TPMPolicyAllowUnseal (IN OUT TPM_TRANSPORT *Tpm, IN UINT32 SessionHandle)
{
  EFI_STATUS Status;
  TPM_RESPONSE_READER Parameters;

  if (!TPMProtoBeginCommand (Tpm, TPM_CC_PolicyCommandCode, FALSE) ||
      !TPMProtoAddU32BE (Tpm, SessionHandle) ||
      !TPMProtoAddU32BE (Tpm, TPM_CC_Unseal)) {
    return EFI_BAD_BUFFER_SIZE;
  }
  Status = TPMProtoSubmitCommand (Tpm, FALSE, NULL, &Parameters);
  if (!EFI_ERROR (Status) && (Parameters.Offset != Parameters.Length)) {
    return EFI_COMPROMISED_DATA;
  }
  return Status;
}

STATIC EFI_STATUS TPMPolicyReadDigest (
  IN OUT TPM_TRANSPORT *Tpm, IN UINT32 SessionHandle, OUT UINT8 PolicyDigest[TPM_SHA256_SIZE]
  )
{
  EFI_STATUS Status;
  TPM_RESPONSE_READER Parameters;
  CONST UINT8 *DigestBytes;

  if (!TPMProtoBeginCommand (Tpm, TPM_CC_PolicyGetDigest, FALSE) ||
      !TPMProtoAddU32BE (Tpm, SessionHandle)) {
    return EFI_BAD_BUFFER_SIZE;
  }
  Status = TPMProtoSubmitCommand (Tpm, FALSE, NULL, &Parameters);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (!TPMProtoReadBytes (&Parameters, 2, &DigestBytes) ||
      (TPMProtoReadU16BE (DigestBytes) != TPM_SHA256_SIZE) ||
      !TPMProtoReadBytes (&Parameters, TPM_SHA256_SIZE, &DigestBytes) ||
      (Parameters.Offset != Parameters.Length)) {
    return EFI_COMPROMISED_DATA;
  }
  CopyMem (PolicyDigest, DigestBytes, TPM_SHA256_SIZE);
  return EFI_SUCCESS;
}

// ---------- Policy orchestration (no wire encoding here) ----------
// Caller owns SessionHandle and must flush it, including on partial failure.
STATIC EFI_STATUS TPMBuildPcr0Policy (
  IN OUT TPM_TRANSPORT *Tpm, IN UINT8 SessionType,
  OUT UINT32 *SessionHandle, OUT UINT8 PolicyDigest[TPM_SHA256_SIZE]
  )
{
  EFI_STATUS Status;
  UINT8 NonceCaller[TPM_SHA256_SIZE] = { 0 };

  if ((Tpm->PcrBanks & EFI_TCG2_BOOT_HASH_ALG_SHA256) == 0) {
    return EFI_UNSUPPORTED;
  }
  Status = TPMGetSessionNonce (Tpm, NonceCaller);
  if (!EFI_ERROR (Status)) {
    Status = TPMStartPolicySession (Tpm, SessionType, NonceCaller, SessionHandle);
  }
  TpmOpsWipe (NonceCaller, sizeof (NonceCaller));
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = TPMPolicyCurrentPcr0 (Tpm, *SessionHandle);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = TPMPolicyAllowUnseal (Tpm, *SessionHandle);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = TPMPolicyReadDigest (Tpm, *SessionHandle, PolicyDigest);
  return Status;
}

// ---------- Sealed-object commands ----------

STATIC EFI_STATUS TPMCreateSealedData (
  IN OUT TPM_TRANSPORT *Tpm, IN UINT32 ParentHandle,
  IN CONST UINT8 *Secret, IN UINTN SecretSize,
  IN CONST UINT8 *Auth, IN UINTN AuthSize,
  IN CONST UINT8 PolicyDigest[TPM_SHA256_SIZE], IN OUT TPM_OPS_BLOB *Blob
  )
{
  EFI_STATUS Status;
  TPM_RESPONSE_READER Parameters;

  if (!TPMProtoBeginCommand (Tpm, TPM_CC_Create, TRUE) ||
      !TPMProtoAddU32BE (Tpm, ParentHandle) ||
      !TPMProtoAddPasswordAuthorization (Tpm, NULL, 0) ||
      // TPM2B_SENSITIVE_CREATE: userAuth TPM2B followed by data TPM2B.
      !TPMProtoAddU16BE (Tpm, (UINT16)(4 + AuthSize + SecretSize)) ||
      !TPMProtoAddU16BE (Tpm, (UINT16)AuthSize) ||
      !TPMProtoAddBytes (Tpm, Auth, AuthSize) ||
      !TPMProtoAddU16BE (Tpm, (UINT16)SecretSize) ||
      !TPMProtoAddBytes (Tpm, Secret, SecretSize)) {
    return EFI_BAD_BUFFER_SIZE;
  }

  if (Blob->Pcr0) {
    // TPM2B_PUBLIC: a policy-only keyedHash sealed-data object.
    if (!TPMProtoAddU16BE (Tpm, 46) || // size of the following TPMT_PUBLIC
        !TPMProtoAddU16BE (Tpm, TPM_ALG_KEYEDHASH) ||
        !TPMProtoAddU16BE (Tpm, TPM_ALG_SHA256) ||
        !TPMProtoAddU32BE (Tpm, TPM_POLICY_OBJECT_ATTRIBUTES) ||
        !TPMProtoAddU16BE (Tpm, TPM_SHA256_SIZE) ||
        !TPMProtoAddBytes (Tpm, PolicyDigest, TPM_SHA256_SIZE) ||
        !TPMProtoAddU16BE (Tpm, TPM_ALG_NULL) || // keyedHash scheme
        !TPMProtoAddU16BE (Tpm, 0)) { // unique
      return EFI_BAD_BUFFER_SIZE;
    }
  } else if (!TPMProtoAddBytes (Tpm, mSealedPublic, sizeof (mSealedPublic))) {
    return EFI_BAD_BUFFER_SIZE;
  }

  // Creation evidence selection is NOT the release policy (authPolicy above).
  if (!TPMProtoAddU16BE (Tpm, 0) || // outsideInfo
      !TPMProtoAddU32BE (Tpm, 0)) { // creationPCR.count
    return EFI_BAD_BUFFER_SIZE;
  }
  Status = TPMProtoSubmitCommand (Tpm, FALSE, NULL, &Parameters);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (!TPMProtoReadTpm2B (&Parameters, Blob->Private, sizeof (Blob->Private), &Blob->PrivateSize) ||
      !TPMProtoReadTpm2B (&Parameters, Blob->Public, sizeof (Blob->Public), &Blob->PublicSize) ||
      !TPMProtoReadTpm2B (&Parameters, NULL, 0, NULL) || // creationData
      !TPMProtoReadTpm2B (&Parameters, NULL, 0, NULL) || // creationHash
      !TPMProtoReadBytes (&Parameters, 6, NULL) ||     // ticket tag + hierarchy
      !TPMProtoReadTpm2B (&Parameters, NULL, 0, NULL) || // ticket digest
      (Parameters.Offset != Parameters.Length) || !TPMBlobIsValid (Blob)) {
    return EFI_COMPROMISED_DATA;
  }
  if (Blob->Pcr0 &&
      (!TPMBlobHasPcr0PolicyTemplate (Blob) ||
       CompareMem (Blob->Public + TPM_PUBLIC_AUTH_POLICY_OFFSET, PolicyDigest, TPM_SHA256_SIZE) != 0)) {
    return EFI_COMPROMISED_DATA;
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS TPMLoadSealedData (
  IN OUT TPM_TRANSPORT *Tpm, IN UINT32 ParentHandle,
  IN CONST TPM_OPS_BLOB *Blob, OUT UINT32 *ObjectHandle
  )
{
  EFI_STATUS Status;
  TPM_RESPONSE_READER Parameters;

  if (!TPMProtoBeginCommand (Tpm, TPM_CC_Load, TRUE) ||
      !TPMProtoAddU32BE (Tpm, ParentHandle) ||
      !TPMProtoAddPasswordAuthorization (Tpm, NULL, 0) ||
      !TPMProtoAddBytes (Tpm, Blob->Private, Blob->PrivateSize) ||
      !TPMProtoAddBytes (Tpm, Blob->Public, Blob->PublicSize)) {
    return EFI_BAD_BUFFER_SIZE;
  }
  Status = TPMProtoSubmitCommand (Tpm, FALSE, ObjectHandle, &Parameters);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (!TPMProtoReadTpm2B (&Parameters, NULL, 0, NULL) || // loaded object's Name
      (Parameters.Offset != Parameters.Length)) {
    return EFI_COMPROMISED_DATA;
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS TPMUnsealData (
  IN OUT TPM_TRANSPORT *Tpm, IN UINT32 ObjectHandle, IN UINT32 PolicySession,
  IN CONST UINT8 *Auth, IN UINTN AuthSize,
  OUT UINT8 *Secret, IN UINTN Capacity, OUT UINTN *SecretSize
  )
{
  EFI_STATUS Status;
  TPM_RESPONSE_READER Parameters;
  CONST UINT8 *Data;
  UINTN Size;
  BOOLEAN UsePolicy = PolicySession != 0;
  UINT8 SessionAttributes = 1; // continueSession: explicitly flushed by caller

  if (!TPMProtoBeginCommand (Tpm, TPM_CC_Unseal, TRUE) ||
      !TPMProtoAddU32BE (Tpm, ObjectHandle)) {
    return EFI_BAD_BUFFER_SIZE;
  }
  if (UsePolicy) {
    // TPMS_AUTH_COMMAND: session handle, empty nonce, attributes, empty HMAC.
    if (!TPMProtoAddU32BE (Tpm, 9) || // authorizationSize: 4 + 2 + 1 + 2
        !TPMProtoAddU32BE (Tpm, PolicySession) ||
        !TPMProtoAddU16BE (Tpm, 0) ||
        !TPMProtoAddBytes (Tpm, &SessionAttributes, 1) ||
        !TPMProtoAddU16BE (Tpm, 0)) {
      return EFI_BAD_BUFFER_SIZE;
    }
  } else if (!TPMProtoAddPasswordAuthorization (Tpm, Auth, AuthSize)) {
    return EFI_BAD_BUFFER_SIZE;
  }
  Status = TPMProtoSubmitCommand (Tpm, UsePolicy, NULL, &Parameters);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (!TPMProtoReadBytes (&Parameters, 2, &Data)) {
    return EFI_COMPROMISED_DATA;
  }
  Size = TPMProtoReadU16BE (Data);
  if ((Size == 0) || (Size > TPM_OPS_SECRET_MAX) ||
      !TPMProtoReadBytes (&Parameters, Size, &Data) ||
      (Parameters.Offset != Parameters.Length)) {
    return EFI_COMPROMISED_DATA;
  }
  if (Size > Capacity) {
    *SecretSize = Size;
    return EFI_BUFFER_TOO_SMALL;
  }
  CopyMem (Secret, Data, Size);
  *SecretSize = Size;
  return EFI_SUCCESS;
}

// ---------- Wrap / Unwrap orchestration (no wire encoding here) ----------

STATIC EFI_STATUS
WrapInternal (
  IN EFI_TCG2_PROTOCOL *Tcg2, IN CONST UINT8 *Secret, IN UINTN SecretSize,
  IN CONST UINT8 *Auth, IN UINTN AuthSize, OUT TPM_OPS_BLOB *Blob, OUT UINT32 *TpmRc,
  IN BOOLEAN Pcr0
  )
{
  TPM_TRANSPORT Tpm;
  EFI_STATUS Status;
  EFI_STATUS Cleanup;
  UINT32 ParentHandle = 0;
  UINT32 TrialSession = 0;
  UINT8 PolicyDigest[TPM_SHA256_SIZE] = { 0 };
  if ((Blob == NULL) || (Secret == NULL) || (SecretSize == 0) || (SecretSize > TPM_OPS_SECRET_MAX) ||
      (!Pcr0 && ((Auth == NULL) || (AuthSize == 0) || (AuthSize > TPM_OPS_AUTH_MAX)))) {
    return EFI_INVALID_PARAMETER;
  }
  ZeroMem (Blob, sizeof (*Blob));
  Blob->Pcr0 = Pcr0;
  Status = TPMProtoInitialize (&Tpm, Tcg2, TpmRc);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  // 1. Calculate current-PCR0 + Unseal authPolicy using a TRIAL session.
  if (Pcr0) {
    Status = TPMBuildPcr0Policy (&Tpm, TPM_SE_TRIAL, &TrialSession, PolicyDigest);
    Cleanup = TPMFlushContext (&Tpm, TrialSession);
    if (!EFI_ERROR (Status)) {
      Status = Cleanup;
    }
    if (EFI_ERROR (Status)) {
      goto Done;
    }
  }

  // 2. Create the deterministic owner storage parent; retain its Name in Blob.
  Status = TPMCreateStoragePrimary (&Tpm, &ParentHandle, Blob->ParentName, &Blob->NameSize);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  // 3. Create (not Load) the child containing Secret and the release policy.
  Status = TPMCreateSealedData (&Tpm, ParentHandle, Secret, SecretSize, Auth, AuthSize, PolicyDigest, Blob);

Done:
  // 4. No child handle exists after Create. Only the parent remains to flush.
  Cleanup = TPMFlushContext (&Tpm, ParentHandle);
  if (!EFI_ERROR (Status)) {
    Status = Cleanup;
  }
  TpmOpsWipe (&Tpm, sizeof (Tpm));
  TpmOpsWipe (PolicyDigest, sizeof (PolicyDigest));
  if (EFI_ERROR (Status)) {
    TpmOpsWipe (Blob, sizeof (*Blob));
  }
  return Status;
}

EFI_STATUS
TpmOpsWrap (
  IN EFI_TCG2_PROTOCOL *Tcg2, IN CONST UINT8 *Secret, IN UINTN SecretSize,
  IN CONST UINT8 *Auth, IN UINTN AuthSize, OUT TPM_OPS_BLOB *Blob, OUT UINT32 *TpmRc
  )
{
  return WrapInternal (Tcg2, Secret, SecretSize, Auth, AuthSize, Blob, TpmRc, FALSE);
}

EFI_STATUS
TpmOpsWrapPcr0 (IN EFI_TCG2_PROTOCOL *Tcg2, IN CONST UINT8 *Secret, IN UINTN SecretSize,
  OUT TPM_OPS_BLOB *Blob, OUT UINT32 *TpmRc)
{
  return WrapInternal (Tcg2, Secret, SecretSize, NULL, 0, Blob, TpmRc, TRUE);
}

STATIC EFI_STATUS
UnwrapInternal (
  IN EFI_TCG2_PROTOCOL *Tcg2, IN CONST TPM_OPS_BLOB *Blob,
  IN CONST UINT8 *Auth, IN UINTN AuthSize, OUT UINT8 *Secret,
  IN OUT UINTN *SecretSize, OUT UINT32 *TpmRc, IN BOOLEAN Pcr0
  )
{
  TPM_TRANSPORT Tpm;
  EFI_STATUS Status;
  EFI_STATUS Cleanup;
  UINT32 ParentHandle = 0;
  UINT32 ObjectHandle = 0;
  UINT32 PolicySession = 0;
  UINT8 PolicyDigest[TPM_SHA256_SIZE] = { 0 };
  UINT8 ParentName[68];
  UINT16 ParentNameSize = 0;
  UINTN Capacity;

  if (!TPMBlobIsValid (Blob) || Blob->Pcr0 != Pcr0 || (Pcr0 && !TPMBlobHasPcr0PolicyTemplate (Blob)) ||
      (!Pcr0 && ((Auth == NULL) || (AuthSize == 0) || (AuthSize > TPM_OPS_AUTH_MAX))) ||
      (Secret == NULL) || (SecretSize == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  Capacity = *SecretSize;
  *SecretSize = 0;
  TpmOpsWipe (Secret, Capacity);
  Status = TPMProtoInitialize (&Tpm, Tcg2, TpmRc);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  // 1. Recreate the same parent and verify its Name before loading the child.
  Status = TPMCreateStoragePrimary (&Tpm, &ParentHandle, ParentName, &ParentNameSize);
  if (EFI_ERROR (Status)) {
    goto Done;
  }
  if ((ParentNameSize != Blob->NameSize) ||
      (CompareMem (ParentName, Blob->ParentName, ParentNameSize) != 0)) {
    Status = EFI_SECURITY_VIOLATION;
    goto Done;
  }

  // 2. Load the protected public/private blobs. This does not release plaintext.
  Status = TPMLoadSealedData (&Tpm, ParentHandle, Blob, &ObjectHandle);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  // 3. Execute the same policy in a real POLICY session, not a TRIAL session.
  if (Pcr0) {
    Status = TPMBuildPcr0Policy (&Tpm, TPM_SE_POLICY, &PolicySession, PolicyDigest);
    if (EFI_ERROR (Status)) {
      goto Done;
    }
    if (CompareMem (PolicyDigest, Blob->Public + TPM_PUBLIC_AUTH_POLICY_OFFSET, TPM_SHA256_SIZE) != 0) {
      // Early rejection only; TPM still enforces authPolicy during Unseal.
      Status = EFI_SECURITY_VIOLATION;
      goto Done;
    }
  }

  // 4. Ask TPM to release the data, authorized by the policy session.
  // Password mode alone has PolicySession=0 and uses Auth instead.
  Status = TPMUnsealData (&Tpm, ObjectHandle, PolicySession, Auth, AuthSize, Secret, Capacity, SecretSize);

Done:
  // 5. Always attempt cleanup of every handle acquired, even on partial failure.
  Cleanup = TPMFlushContext (&Tpm, PolicySession);
  if (!EFI_ERROR (Status)) { Status = Cleanup; }
  Cleanup = TPMFlushContext (&Tpm, ObjectHandle);
  if (!EFI_ERROR (Status)) { Status = Cleanup; }
  Cleanup = TPMFlushContext (&Tpm, ParentHandle);
  if (!EFI_ERROR (Status)) { Status = Cleanup; }
  TpmOpsWipe (&Tpm, sizeof (Tpm));
  TpmOpsWipe (PolicyDigest, sizeof (PolicyDigest));
  if (EFI_ERROR (Status)) {
    TpmOpsWipe (Secret, Capacity);
    if (Status != EFI_BUFFER_TOO_SMALL) { *SecretSize = 0; }
  }
  return Status;
}

EFI_STATUS
TpmOpsUnwrap (
  IN EFI_TCG2_PROTOCOL *Tcg2, IN CONST TPM_OPS_BLOB *Blob,
  IN CONST UINT8 *Auth, IN UINTN AuthSize, OUT UINT8 *Secret,
  IN OUT UINTN *SecretSize, OUT UINT32 *TpmRc
  )
{
  return UnwrapInternal (Tcg2, Blob, Auth, AuthSize, Secret, SecretSize, TpmRc, FALSE);
}

EFI_STATUS
TpmOpsUnwrapPcr0 (IN EFI_TCG2_PROTOCOL *Tcg2, IN CONST TPM_OPS_BLOB *Blob,
  OUT UINT8 *Secret, IN OUT UINTN *SecretSize, OUT UINT32 *TpmRc)
{
  return UnwrapInternal (Tcg2, Blob, NULL, 0, Secret, SecretSize, TpmRc, TRUE);
}

// ---------- Application record codec (little endian, NOT TPM wire format) ----------

STATIC UINT32 TPMRecordReadU32LE (IN CONST UINT8 *Data)
{
  return Data[0] | ((UINT32)Data[1] << 8) | ((UINT32)Data[2] << 16) | ((UINT32)Data[3] << 24);
}
STATIC VOID TPMRecordWriteU32LE (OUT UINT8 *Data, IN UINT32 Value)
{
  Data[0] = (UINT8)Value; Data[1] = (UINT8)(Value >> 8);
  Data[2] = (UINT8)(Value >> 16); Data[3] = (UINT8)(Value >> 24);
}

EFI_STATUS TpmOpsEncode (IN CONST TPM_OPS_BLOB *Blob, OUT UINT8 *Data, IN OUT UINTN *Size)
{
  UINTN Needed;
  if (!TPMBlobIsValid (Blob) || (Blob->Pcr0 && !TPMBlobHasPcr0PolicyTemplate (Blob)) || (Size == NULL)) { return EFI_INVALID_PARAMETER; }
  Needed = TPM_OPS_HEADER_SIZE + Blob->NameSize + Blob->PublicSize + Blob->PrivateSize;
  if ((Data == NULL) || (*Size < Needed)) { *Size = Needed; return EFI_BUFFER_TOO_SMALL; }
  ZeroMem (Data, Needed);
  CopyMem (Data, Blob->Pcr0 ? "TPMWRAP2" : "TPMWRAP1", 8);
  TPMRecordWriteU32LE (Data + 8, Blob->Pcr0 ? 2 : 1);
  TPMRecordWriteU32LE (Data + 12, TPM_OPS_HEADER_SIZE);
  TPMRecordWriteU32LE (Data + 16, Blob->Pcr0 ? 2 : 1); // PCR0 policy or password
  TPMRecordWriteU32LE (Data + 20, 1); // parent template ID
  TPMRecordWriteU32LE (Data + 24, Blob->NameSize);
  TPMRecordWriteU32LE (Data + 28, Blob->PublicSize);
  TPMRecordWriteU32LE (Data + 32, Blob->PrivateSize);
  CopyMem (Data + TPM_OPS_HEADER_SIZE, Blob->ParentName, Blob->NameSize);
  CopyMem (Data + TPM_OPS_HEADER_SIZE + Blob->NameSize, Blob->Public, Blob->PublicSize);
  CopyMem (Data + TPM_OPS_HEADER_SIZE + Blob->NameSize + Blob->PublicSize, Blob->Private, Blob->PrivateSize);
  *Size = Needed;
  return EFI_SUCCESS;
}

EFI_STATUS TpmOpsDecode (IN CONST UINT8 *Data, IN UINTN Size, OUT TPM_OPS_BLOB *Blob)
{
  UINT32 Name;
  UINT32 Public;
  UINT32 Private;
  BOOLEAN Pcr0;
  if ((Data == NULL) || (Blob == NULL)) { return EFI_INVALID_PARAMETER; }
  ZeroMem (Blob, sizeof (*Blob));
  Pcr0 = Size >= TPM_OPS_HEADER_SIZE && CompareMem (Data, "TPMWRAP2", 8) == 0;
  if ((Size < TPM_OPS_HEADER_SIZE) || (Size > TPM_OPS_BLOB_MAX) ||
      (CompareMem (Data, Pcr0 ? "TPMWRAP2" : "TPMWRAP1", 8) != 0) || (TPMRecordReadU32LE (Data + 8) != (Pcr0 ? 2U : 1U)) ||
      (TPMRecordReadU32LE (Data + 12) != TPM_OPS_HEADER_SIZE) || (TPMRecordReadU32LE (Data + 16) != (Pcr0 ? 2U : 1U)) ||
      (TPMRecordReadU32LE (Data + 20) != 1) || (TPMRecordReadU32LE (Data + 36) != 0)) {
    return EFI_COMPROMISED_DATA;
  }
  Name = TPMRecordReadU32LE (Data + 24);
  Public = TPMRecordReadU32LE (Data + 28);
  Private = TPMRecordReadU32LE (Data + 32);
  if ((Name != 36) || (Public < 2) || (Public > sizeof (Blob->Public)) ||
      (Private < 2) || (Private > sizeof (Blob->Private)) ||
      (Size != TPM_OPS_HEADER_SIZE + Name + Public + Private)) {
    return EFI_COMPROMISED_DATA;
  }
  Blob->NameSize = (UINT16)Name; Blob->PublicSize = (UINT16)Public; Blob->PrivateSize = (UINT16)Private;
  Blob->Pcr0 = Pcr0;
  CopyMem (Blob->ParentName, Data + TPM_OPS_HEADER_SIZE, Name);
  CopyMem (Blob->Public, Data + TPM_OPS_HEADER_SIZE + Name, Public);
  CopyMem (Blob->Private, Data + TPM_OPS_HEADER_SIZE + Name + Public, Private);
  return TPMBlobIsValid (Blob) && (!Pcr0 || TPMBlobHasPcr0PolicyTemplate (Blob)) ? EFI_SUCCESS : EFI_COMPROMISED_DATA;
}
