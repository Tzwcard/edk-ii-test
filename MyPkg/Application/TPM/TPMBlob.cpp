/** @file
  TPMSEAL1 v1 记录编解码及封存对象格式校验。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "TPMBlob.h"
#include "../Util/ValueAccess.h"
extern "C" {
#include <IndustryStandard/Tpm20.h>
#include <Library/BaseMemoryLib.h>
}

BOOLEAN TPMBlob::IsValid(IN CONST TPM_SEALED_BLOB *Blob) {
    return Blob != NULL && Blob->Sha256PcrMask != 0
           && (Blob->Sha256PcrMask & ~TPM_SHA256_PCR_MASK_ALL) == 0 && Blob->NameSize == 36
           && Blob->PublicSize >= 48 && Blob->PublicSize <= sizeof(Blob->Public)
           && Blob->PrivateSize >= 2 && Blob->PrivateSize <= sizeof(Blob->Private)
           && GetBe16(Blob->ParentName) + 2 == Blob->NameSize
           && GetBe16(Blob->ParentName + 2) == TPM_ALG_SHA256
           && GetBe16(Blob->Public) + 2 == Blob->PublicSize
           && GetBe16(Blob->Private) + 2 == Blob->PrivateSize
           && GetBe16(Blob->Public + 2) == TPM_ALG_KEYEDHASH
           && GetBe16(Blob->Public + 4) == TPM_ALG_SHA256
           && GetBe32(Blob->Public + 6) == TPM_SEALED_OBJECT_ATTRIBUTES
           && GetBe16(Blob->Public + 10) == SHA256_DIGEST_SIZE
           && GetBe16(Blob->Public + 44) == TPM_ALG_NULL
           && (UINTN)GetBe16(Blob->Public + 46) + 48 == Blob->PublicSize;
}

EFI_STATUS TPMBlob::Encode(IN CONST TPM_SEALED_BLOB *Blob, OUT UINT8 *Data, IN OUT UINTN *Size) {
    if (!IsValid(Blob) || Size == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    UINTN Needed = TPM_SEALED_HEADER_SIZE + Blob->NameSize + Blob->PublicSize + Blob->PrivateSize;
    if (Data == NULL || *Size < Needed) {
        *Size = Needed;
        return EFI_BUFFER_TOO_SMALL;
    }
    ZeroMem(Data, Needed);
    CopyMem(Data, "TPMSEAL1", 8);
    PutLe32(Data + 8, TPM_SEALED_RECORD_VERSION);
    PutLe32(Data + 12, TPM_SEALED_HEADER_SIZE);
    PutLe32(Data + 16, TPM_SEALED_POLICY_ONLY);
    PutLe32(Data + 20, 1);
    PutLe32(Data + 24, Blob->NameSize);
    PutLe32(Data + 28, Blob->PublicSize);
    PutLe32(Data + 32, Blob->PrivateSize);
    PutLe32(Data + 36, Blob->Sha256PcrMask);
    CopyMem(Data + TPM_SEALED_HEADER_SIZE, Blob->ParentName, Blob->NameSize);
    CopyMem(Data + TPM_SEALED_HEADER_SIZE + Blob->NameSize, Blob->Public, Blob->PublicSize);
    CopyMem(
        Data + TPM_SEALED_HEADER_SIZE + Blob->NameSize + Blob->PublicSize,
        Blob->Private,
        Blob->PrivateSize);
    *Size = Needed;
    return EFI_SUCCESS;
}

EFI_STATUS TPMBlob::Decode(IN CONST UINT8 *Data, IN UINTN Size, OUT TPM_SEALED_BLOB *Blob) {
    if (Blob != NULL) {
        ZeroMem(Blob, sizeof(*Blob));
    }
    if (Data == NULL || Blob == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    if (Size < TPM_SEALED_HEADER_SIZE || Size > TPM_SEALED_RECORD_MAX) {
        return EFI_COMPROMISED_DATA;
    }
    if (GetLe32(Data + 8) != TPM_SEALED_RECORD_VERSION || CompareMem(Data, "TPMSEAL1", 8) != 0
        || GetLe32(Data + 12) != TPM_SEALED_HEADER_SIZE
        || GetLe32(Data + 16) != TPM_SEALED_POLICY_ONLY || GetLe32(Data + 20) != 1) {
        return EFI_COMPROMISED_DATA;
    }
    UINT32 Mask = GetLe32(Data + 36);
    UINT32 Name = GetLe32(Data + 24), Public = GetLe32(Data + 28);
    UINT32 Private = GetLe32(Data + 32);
    if (Mask == 0 || (Mask & ~TPM_SHA256_PCR_MASK_ALL) != 0 || Name != 36 || Public < 2
        || Public > sizeof(Blob->Public) || Private < 2 || Private > sizeof(Blob->Private)
        || Size != TPM_SEALED_HEADER_SIZE + Name + Public + Private) {
        return EFI_COMPROMISED_DATA;
    }
    Blob->Sha256PcrMask = Mask;
    Blob->NameSize = (UINT16)Name;
    Blob->PublicSize = (UINT16)Public;
    Blob->PrivateSize = (UINT16)Private;
    CopyMem(Blob->ParentName, Data + TPM_SEALED_HEADER_SIZE, Name);
    CopyMem(Blob->Public, Data + TPM_SEALED_HEADER_SIZE + Name, Public);
    CopyMem(Blob->Private, Data + TPM_SEALED_HEADER_SIZE + Name + Public, Private);
    if (!IsValid(Blob)) {
        ZeroMem(Blob, sizeof(*Blob));
        return EFI_COMPROMISED_DATA;
    }
    return EFI_SUCCESS;
}
