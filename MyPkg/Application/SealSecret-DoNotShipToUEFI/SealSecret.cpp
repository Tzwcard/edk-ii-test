/** @file

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

extern "C" {
#include <Uefi.h>
#include <Protocol/NvmExpressPassthru.h>
#include <Protocol/DevicePath.h>
#include <Protocol/ShellParameters.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
}

#include "../NVMe/InfoFetch.h"
#include "../DataProcess/PskGen.h"

#include "../Util/DebugPrint.h"
#include "../Util/Memory.h"
#include "../Util/ValueAccess.h"

#include "SealSecret.h"

#define SEAL_MEMORY_BUFFER_SIZE_MAX (10 * 1024) // 10K

extern "C"
EFI_STATUS
EFIAPI
UefiMain (IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable)
{
  EFI_STATUS Status = EFI_SUCCESS;

  // 命令行相关
  EFI_SHELL_PARAMETERS_PROTOCOL *Parameters = NULL;
  UINTN Index = 0;
  UINTN Count = 0;

  // NVMe 相关
  EFI_HANDLE *NVMePassThruHandles = NULL;
  NVME_DRIVE_INFO DriveInfo = { 0 };

  // PSK
  UINT8 PresharedUserKeyOriginal[PSK_SIZE] = { 0 };
  
  // Memory buffer
  MEMORY_BUFFER MemoryBuffer = { 0 };

  // 程序输入 argc / argv，目前可以留空？或者用marco #if 0 忽略？
  Status = gBS->HandleProtocol (ImageHandle, &gEfiShellParametersProtocolGuid, (VOID **)&Parameters);
  if (!EFI_ERROR(Status)) {
    for (Index = 1; Index < Parameters->Argc; Index++) {
        // TODO: add some codes?
    }
  }

  // 获取所有 NVMe 控制器
  LOG_V("STEP - Fetch all NVMe controllers info\r\n");
  Status = gBS->LocateHandleBuffer (ByProtocol, &gEfiNvmExpressPassThruProtocolGuid, NULL, &Count, &NVMePassThruHandles);
  if (EFI_ERROR (Status)) { LOG_E("No NVMe PassThru controllers available: %r\r\n", Status); return Status; }
  if (Count != 1) { 
    Status = (Count == 0) ? EFI_NOT_FOUND : EFI_UNSUPPORTED;
    LOG_E("Should be only 1 controller available.\r\n");
    goto Done;
  }
  
  // 获取 NVMe 信息
  Status = NVMeGetControllerInfo(&DriveInfo, NVMePassThruHandles[0]);
  if (EFI_ERROR (Status)) { LOG_E("Failed to get NVMe Controller Info\r\n"); goto Done; }

  // 检查安全设置
  if (DriveInfo.SecurityFeature == 0) { 
    Status = EFI_UNSUPPORTED;
    LOG_E("NVMe drive does not support any security feature.\r\n");
    goto Done;
  }
  FreePool (NVMePassThruHandles);
  NVMePassThruHandles = NULL;

  // PSK(Model, Serial, salt) -> PresharedUserKeyOriginal
  Status = GeneratePSK(PresharedUserKeyOriginal, &DriveInfo);
  if (EFI_ERROR (Status)) { LOG_E("Failed to generate pre-shared user key (original)\r\n"); goto Done; }

  // MemoryBuffer 同时作为 IN | OUT
  MemoryBuffer.Data = (UINT8 *)AllocatePool (SEAL_MEMORY_BUFFER_SIZE_MAX);
  if (MemoryBuffer.Data == NULL) {
    Status = EFI_OUT_OF_RESOURCES;
    LOG_E("Failed to allocate memory %u\r\n", (UINT32)SEAL_MEMORY_BUFFER_SIZE_MAX);
    goto Done;
  }
  ZeroMem(MemoryBuffer.Data, MemoryBuffer.Capacity);
  MemoryBuffer.Capacity = SEAL_MEMORY_BUFFER_SIZE_MAX;
  MemoryBuffer.Size     = 0;

  // 将 PresharedUserKeyOriginal 封入 TPM 2.0，使用 PCR 0
  CopyMem(MemoryBuffer.Data, PresharedUserKeyOriginal, sizeof (PresharedUserKeyOriginal));
  MemoryBuffer.Size = sizeof (PresharedUserKeyOriginal);

  Status = TPMSealDataWithPCR0(&MemoryBuffer);
  if (EFI_ERROR (Status)) { LOG_E("Failed to seal pre-shared user key (original)\r\n"); goto Done; }

  // 生成 NVRAM 数据并写入 UEFI NV
  MakeUEFINvramBlob(&MemoryBuffer, DriveInfo);
  Status = WriteUEFINvram(MemoryBuffer);
  if (EFI_ERROR (Status)) { LOG_E("Failed to write TPM blob -> UEFI NV\r\n"); goto Done; }

Done:
  if (MemoryBuffer.Data) FreePool (MemoryBuffer.Data);
  if (NVMePassThruHandles) FreePool (NVMePassThruHandles);
  return Status;
}
