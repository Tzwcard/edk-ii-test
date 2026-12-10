/* Test-only C ABI adapter for the existing swtpm transport / legacy CLI.
 * The migration is PCR-only. Legacy password calls explicitly fail.
 * This adapter is NOT needed when cherry-picking the migration pair.
 */
extern "C" {
#include "../MyPkg/ProofOfConcept/TPMOps/TpmSeal.h"
#include <Library/BaseMemoryLib.h>
}
#include "../MyPkg/Application/TPM/TpmOps-Migrate.h"

static UINT32 TestPcrIndex = 0;

extern "C"
int HostSetPcrIndex(UINT32 PcrIndex) {
    if (PcrIndex >= TPM_MIGRATE_PCR_COUNT) {
        return 0;
    }
    TestPcrIndex = PcrIndex;
    return 1;
}

static TPM_MIGRATE_BLOB ConvertBlob(CONST TPM_OPS_BLOB *Blob) {
    TPM_MIGRATE_BLOB Converted = {};
    if (Blob != NULL) {
        Converted.PcrIndex = TestPcrIndex;
        Converted.NameSize = Blob->NameSize;
        Converted.PublicSize = Blob->PublicSize;
        Converted.PrivateSize = Blob->PrivateSize;
        CopyMem(Converted.ParentName, Blob->ParentName, sizeof(Converted.ParentName));
        CopyMem(Converted.Public, Blob->Public, sizeof(Converted.Public));
        CopyMem(Converted.Private, Blob->Private, sizeof(Converted.Private));
    }
    return Converted;
}

static VOID CopyResult(TPM_OPS_BLOB *Blob, CONST TPM_MIGRATE_BLOB *Converted) {
    if (Blob != NULL) {
        ZeroMem(Blob, sizeof(*Blob));
        Blob->Pcr0 = TRUE; // legacy CLI's policy-mode selector, not a persisted PCR index
        Blob->NameSize = Converted->NameSize;
        Blob->PublicSize = Converted->PublicSize;
        Blob->PrivateSize = Converted->PrivateSize;
        CopyMem(Blob->ParentName, Converted->ParentName, sizeof(Blob->ParentName));
        CopyMem(Blob->Public, Converted->Public, sizeof(Blob->Public));
        CopyMem(Blob->Private, Converted->Private, sizeof(Blob->Private));
    }
}

extern "C"
EFI_STATUS TpmOpsWrap(
    EFI_TCG2_PROTOCOL *, CONST UINT8 *, UINTN, CONST UINT8 *, UINTN, TPM_OPS_BLOB *, UINT32 *
) {
    return EFI_UNSUPPORTED;
}

extern "C"
EFI_STATUS TpmOpsUnwrap(
    EFI_TCG2_PROTOCOL *, CONST TPM_OPS_BLOB *, CONST UINT8 *, UINTN, UINT8 *, UINTN *, UINT32 *
) {
    return EFI_UNSUPPORTED;
}

extern "C"
EFI_STATUS TpmOpsWrapPcr0(
    EFI_TCG2_PROTOCOL *Tcg2, CONST UINT8 *Secret, UINTN SecretSize,
    TPM_OPS_BLOB *Blob, UINT32 *TpmRc
) {
    TCG2TPMProtoMigrate Tpm;
    TPM_MIGRATE_BLOB Converted = {};
    EFI_STATUS Status = Tpm.Wrap(Tcg2, Secret, SecretSize, TestPcrIndex, Blob ? &Converted : NULL, TpmRc);
    CopyResult(Blob, &Converted);
    return Status;
}

extern "C"
EFI_STATUS TpmOpsUnwrapPcr0(
    EFI_TCG2_PROTOCOL *Tcg2, CONST TPM_OPS_BLOB *Blob,
    UINT8 *Secret, UINTN *SecretSize, UINT32 *TpmRc
) {
    TCG2TPMProtoMigrate Tpm;
    TPM_MIGRATE_BLOB Converted = ConvertBlob(Blob);
    return Tpm.Unwrap(Tcg2, Blob ? &Converted : NULL, TestPcrIndex, Secret, SecretSize, TpmRc);
}

extern "C"
EFI_STATUS TpmOpsEncode(CONST TPM_OPS_BLOB *Blob, UINT8 *Data, UINTN *Size) {
    TPM_MIGRATE_BLOB Converted = ConvertBlob(Blob);
    return TCG2TPMProtoMigrate::Encode(Blob ? &Converted : NULL, Data, Size);
}

extern "C"
EFI_STATUS TpmOpsDecode(CONST UINT8 *Data, UINTN Size, TPM_OPS_BLOB *Blob) {
    TPM_MIGRATE_BLOB Converted = {};
    EFI_STATUS Status = TCG2TPMProtoMigrate::Decode(Data, Size, Blob ? &Converted : NULL);
    if (!EFI_ERROR(Status) && Converted.PcrIndex != TestPcrIndex) {
        Status = EFI_SECURITY_VIOLATION;
    }
    CopyResult(Blob, &Converted);
    return Status;
}

extern "C"
VOID TpmOpsWipe(VOID *Data, UINTN Size) {
    TCG2TPMProtoMigrate::Wipe(Data, Size);
}
