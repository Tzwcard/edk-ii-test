// Link-only fixture: constructors and API addresses only, no TPM operations.
#include "../../MyPkg/Application/TPM/TPMSecurity.h"
extern "C" EFI_STATUS EFIAPI UefiMain(EFI_HANDLE, EFI_SYSTEM_TABLE *) {
    TPMSecurity Security;
    TPMSecurity *volatile Keep = &Security;
    using SealType = EFI_STATUS (TPMSecurity::*)(EFI_TCG2_PROTOCOL *, CONST UINT8 *, UINTN,
        TPM_SHA256_SELECTION, TPM_SEALED_BLOB *, UINT32 *);
    using UnsealType = EFI_STATUS (TPMSecurity::*)(EFI_TCG2_PROTOCOL *, CONST TPM_SEALED_BLOB *,
        TPM_SHA256_SELECTION, UINT8 *, UINTN *, UINT32 *);
    using ReadType = EFI_STATUS (TPMCommand::*)(EFI_TCG2_PROTOCOL *, UINT32, UINT8 *, UINT32 *, UINT32 *);
    using ExtendType = EFI_STATUS (TPMCommand::*)(EFI_TCG2_PROTOCOL *, UINT32, CONST UINT8 *, UINT32 *);
    using MeasureType = EFI_STATUS (TPMCommand::*)(EFI_TCG2_PROTOCOL *, UINT32,
        CONST VOID *, UINTN, UINT32, CONST UINT8 *, UINT32);
    SealType volatile Seal = &TPMSecurity::Seal;
    using ExpectedSealType = EFI_STATUS (TPMSecurity::*)(
        EFI_TCG2_PROTOCOL *, CONST UINT8 *, UINTN, TPM_SHA256_SELECTION,
        CONST UINT8 *, TPM_SEALED_BLOB *, UINT32 *);
    ExpectedSealType volatile ExpectedSeal = &TPMSecurity::SealForPcrDigest;
    UnsealType volatile Unseal = &TPMSecurity::Unseal;
    ReadType volatile Read = &TPMCommand::ReadPcr;
    ExtendType volatile Extend = &TPMCommand::ExtendPcr;
    MeasureType volatile Measure = &TPMCommand::MeasureAndExtend;
    using EncodeType = EFI_STATUS (*)(CONST TPM_SEALED_BLOB *, UINT8 *, UINTN *);
    using DecodeType = EFI_STATUS (*)(CONST UINT8 *, UINTN, TPM_SEALED_BLOB *);
    EncodeType volatile Encode = &TPMBlob::Encode;
    DecodeType volatile Decode = &TPMBlob::Decode;
    (VOID)Keep; (VOID)Seal; (VOID)Unseal; (VOID)Read; (VOID)Extend; (VOID)Measure;
    (VOID)Encode; (VOID)Decode;
    (VOID)ExpectedSeal;
    return EFI_SUCCESS;
}
