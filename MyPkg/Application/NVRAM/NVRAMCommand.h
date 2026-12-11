/** @file
  封装运行时服务表的 GetVariable() 和 SetVariable()。
  根据 Name 和 GUID 定位 UEFI 变量，执行读写和删除操作。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef NVRAM_COMMAND_H_
#define NVRAM_COMMAND_H_

extern "C" {
#include <Uefi.h>
}

class NVRAMCommand {
public:
    // 借用运行时服务表，默认使用构造时的 gRT。
    explicit NVRAMCommand(IN EFI_RUNTIME_SERVICES *Runtime = NULL);

    EFI_STATUS GetVariable(
        IN CONST CHAR16 *Name, IN CONST EFI_GUID &VendorGuid,
        OUT UINT32 *Attributes OPTIONAL, IN OUT UINTN *Size, OUT VOID *Data OPTIONAL
    ) const;
    EFI_STATUS SetVariable(
        IN CONST CHAR16 *Name, IN CONST EFI_GUID &VendorGuid, IN UINT32 Attributes,
        IN UINTN Size, IN CONST VOID *Data
    ) const;
    EFI_STATUS DeleteVariable(IN CONST CHAR16 *Name, IN CONST EFI_GUID &VendorGuid) const;

private:
    EFI_RUNTIME_SERVICES *_runtime;
};

#endif
