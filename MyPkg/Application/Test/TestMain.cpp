/** @file
  Test only implemented modules, not the SealSecret plan.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
extern "C" {
#include <Uefi.h>
#include <Protocol/NvmExpressPassthru.h>
#include <Protocol/ShellParameters.h>
#include <Library/BaseLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
}
#include "../NVMe/InfoFetch.h"
#include "TestMain.h"

EFI_STATUS
TestNVMeEnumeration (VOID)
{
  EFI_STATUS Status;
  EFI_HANDLE *Handles = NULL;
  UINTN Count = 0;

  Print ((CONST CHAR16 *)L"STEP - Fetch all NVMe controllers info\r\n");
  Status = gBS->LocateHandleBuffer (ByProtocol, &gEfiNvmExpressPassThruProtocolGuid, NULL, &Count, &Handles);
  if (EFI_ERROR (Status)) {
    Print ((CONST CHAR16 *)L"No NVMe PassThru controllers available: %r\r\n", Status);
    return Status;
  }

  Print ((CONST CHAR16 *)L"NVMe controller count: %u\r\n", (UINT32)Count);
  FreePool (Handles);
  return EFI_SUCCESS;
}

EFI_STATUS
TestNVMeInfoFetch (VOID)
{
  EFI_STATUS Status;
  EFI_HANDLE *Handles = NULL;
  UINTN Count = 0;
  NVME_DRIVE_INFO DriveInfo = { 0 };

  // Same implemented flow as SealSecret.UefiMain().
  Print ((CONST CHAR16 *)L"STEP - Fetch all NVMe controllers info\r\n");
  Status = gBS->LocateHandleBuffer (ByProtocol, &gEfiNvmExpressPassThruProtocolGuid, NULL, &Count, &Handles);
  if (EFI_ERROR (Status)) {
    Print ((CONST CHAR16 *)L"No NVMe PassThru controllers available: %r\r\n", Status);
    return Status;
  }
  if (Count != 1) {
    Print ((CONST CHAR16 *)L"Should be only 1 controller available; found %u.\r\n", (UINT32)Count);
    FreePool (Handles);
    return Count == 0 ? EFI_NOT_FOUND : EFI_UNSUPPORTED;
  }

  Print ((CONST CHAR16 *)L"STEP - NVMeGetControllerInfo\r\n");
  Status = NVMeGetControllerInfo (&DriveInfo, Handles[0]);
  FreePool (Handles);
  Print ((CONST CHAR16 *)L"NVMeGetControllerInfo: %r\r\n", Status);
  if (EFI_ERROR (Status)) {
    Print ((CONST CHAR16 *)L"Query failed; partial security fields are not interpreted.\r\n");
    return Status;
  }

  Print ((CONST CHAR16 *)L"Model: %.*a\r\nSerial: %.*a\r\nFirmware: %.*a\r\n", 40, DriveInfo.Model, 20, DriveInfo.Serial, 8, DriveInfo.Firmware);
  Print ((CONST CHAR16 *)L"Ok: 0x%02x\r\nSecurity Send/Receive supported: %u\r\n",
    (UINT32)DriveInfo.Ok, (UINT32)DriveInfo.SupportSecurityRecvSend);
  Print ((CONST CHAR16 *)L"Ability: 0x%02x\r\nSecurityFeature: 0x%04x\r\n",
    (UINT32)DriveInfo.Ability, (UINT32)DriveInfo.SecurityFeature);
  Print ((CONST CHAR16 *)L"IsEnabled: 0x%02x\r\nIsLocked: 0x%02x\r\nOpalSSCVersionFlag: 0x%02x\r\nPyriteSSCVersionFlag: 0x%02x\r\n",
    (UINT32)DriveInfo.IsEnabled, (UINT32)DriveInfo.IsLocked, (UINT32)DriveInfo.OpalSSCVersionFlag, (UINT32)DriveInfo.PyriteSSCVersionFlag);
  if (DriveInfo.SecurityFeature & NVME_INFO_SEC_FEATURE_ATA_SECURITY) {
    Print ((CONST CHAR16 *)L"AtaFrozen: %u\r\n", (UINT32)DriveInfo.AtaFrozen);
  } else {
    Print ((CONST CHAR16 *)L"AtaFrozen: N/A (ATA Security not reported as supported).\r\n");
  }
  Print ((CONST CHAR16 *)L"MBR Shadow Available: %02x\r\n", DriveInfo.MBRShadowAvailable);
  return EFI_SUCCESS;
}

extern "C"
EFI_STATUS
EFIAPI
UefiMain (IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable)
{
  EFI_STATUS Status;
  EFI_SHELL_PARAMETERS_PROTOCOL *Parameters = NULL;
  CONST CHAR16 *Command;

  Print ((CONST CHAR16 *)L"TestMain - implemented module tests (read-only)\r\n");
  Status = gBS->HandleProtocol (ImageHandle, &gEfiShellParametersProtocolGuid, (VOID **)&Parameters);
  if (EFI_ERROR (Status)) { return Status; }
  if (Parameters->Argc == 1) {
    Print ((CONST CHAR16 *)L"Usage: TestMain.efi nvme-enum | nvme-info | --help\r\n");
    return EFI_SUCCESS;
  }
  if (Parameters->Argc != 2) {
    Print ((CONST CHAR16 *)L"Choose one test per invocation. Use --help.\r\n");
    return EFI_INVALID_PARAMETER;
  }

  Command = Parameters->Argv[1];
  if (StrCmp (Command, (CONST CHAR16 *)L"--help") == 0 || StrCmp (Command, (CONST CHAR16 *)L"-h") == 0) {
    Print ((CONST CHAR16 *)L"Usage: TestMain.efi nvme-enum | nvme-info | --help\r\n");
    Print ((CONST CHAR16 *)L"  nvme-enum: enumerate NVMe PassThru controllers and print count.\r\n");
    Print ((CONST CHAR16 *)L"  nvme-info: require exactly one controller, call NVMeGetControllerInfo and print results.\r\n");
    return EFI_SUCCESS;
  }

  if (StrCmp (Command, (CONST CHAR16 *)L"nvme-enum") == 0) { return TestNVMeEnumeration (); }
  if (StrCmp (Command, (CONST CHAR16 *)L"nvme-info") == 0) { return TestNVMeInfoFetch (); }

  Print ((CONST CHAR16 *)L"Unknown test: %s. Use --help.\r\n", Command);
  return EFI_INVALID_PARAMETER;
}
