/** @file
**/

#include "TPMOperation.h"

extern "C" {
#include <IndustryStandard/Tpm20.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/Tcg2Protocol.h>
}

#include "../Util/DebugPrint.h"

// Seal && Unseal
// With PCR 0

STATIC
EFI_STATUS
CheckTpmCapability (IN CONST EFI_TCG2_BOOT_SERVICE_CAPABILITY *Capa)
{
  if (Capa == NULL) { return EFI_INVALID_PARAMETER; }

  // 需要检查：TPM 是否存在、TPM 缓冲区能力是否满足与 SHA256 PCR bank 是否可用
  if (!Capa->TPMPresentFlag) {
    LOG_E("TPM not presented.\r\n");
    return EFI_UNSUPPORTED;
  }
  if ((Capa->MaxCommandSize < 512) || (Capa->MaxResponseSize < 512)) {
    LOG_E("TPM comm not match requirement.\r\n");
    return EFI_UNSUPPORTED;
  }
  if ((Capa->ActivePcrBanks & EFI_TCG2_BOOT_HASH_ALG_SHA256) == 0) {
    LOG_E("SHA256 PCR Bank is not available.\r\n");
    return EFI_UNSUPPORTED;
  }

  return EFI_SUCCESS;
}

EFI_STATUS
Seal (IN OUT MEMORY_BUFFER *Buffer)
{
  EFI_STATUS Status = EFI_SUCCESS;
  EFI_TCG2_PROTOCOL *Tcg2 = NULL;
  TPM_OPERATION_BLOB Blob = { 0 };
  EFI_TCG2_BOOT_SERVICE_CAPABILITY TpmCapa = { 0 };
  
  // Init data
  ZeroMem(&TpmCapa, sizeof (TpmCapa));
  ZeroMem(&Blob, sizeof (Blob));

  // 需要 Buffer 合法，而且由于当前 Data 为待封入数据，其内容大小必须是 1~128
  if (Buffer == NULL || Buffer->Data == NULL || Buffer->Capacity == 0 || (Buffer->Size > 128 && Buffer->Size == 0)) {
    return EFI_INVALID_PARAMETER;
  }

  // 获取 TPM2.0 TCG2 Proto
  Status = gBS->LocateProtocol (&gEfiTcg2ProtocolGuid, NULL, (VOID **)Tcg2);
  if (EFI_ERROR (Status)) { LOG_E("TPM 2.0 TCG2 protocol unavailable: %r\r\n", Status)); return Status; }
  if (Tcg2->GetCapability == NULL || Tcg2->SubmitCommand == NULL) {
    LOG_E("No GetCapability() and/or SubmitCommand() on TCG2 Protocol.\r\n");
    return EFI_INVALID_PARAMETER;
  }

  // 检查 TPM 可用性
  TpmCapa.Size = sizeof (TpmCapa);
  Status = Tcg2->GetCapability(Tcg2, &TpmCapa);
  if (EFI_ERROR (Status)) {
    LOG_E("Failed to GetCapability()\r\n");
    return Status;
  }
  Status = CheckTpmCapability (&TpmCapa);
  if (EFI_ERROR (Status)) { return Status; }

  // Get PCR0 Policy digest
  // Get U32 nonce from TPM -> TPM_CC_GetRandom
  // Start auth session     -> TPM_CC_StartAuthSession
  // Get current PCR (should be using 0, since in this stage only PCR0 is reliable)
  // 


  return Status;
}
