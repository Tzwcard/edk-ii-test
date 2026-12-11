/** @file
  通过 NVRAMCommand 读写和删除指定 Name/GUID 的二进制 UEFI 变量。
  UEFINvram.h/.cpp 与 NVRAMCommand.h/.cpp 配套使用。
  INF 包依赖：MdePkg；库依赖：BaseMemoryLib、MemoryAllocationLib、
  UefiRuntimeServicesTableLib。
  模块内 CXX_FLAGS：-std=c++17 -ffreestanding -fno-exceptions -fno-rtti。
  构造和析构函数不写入变量；仅在 ExitBootServices 前调用。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef UEFI_NVRAM_H_
#define UEFI_NVRAM_H_

#include "NVRAMCommand.h"

class UEFINvram {
public:
    static constexpr UINTN MaximumSize = 64 * 1024;
    // 内部持有 NVRAMCommand；借用 Runtime（默认构造时的 gRT）和 Name，
    // 二者须在本对象使用期间有效；GUID 按值保存。
    // 属性为 NV|BS（默认）或 NV|BS|RT，不支持认证写入或追加写入。
    UEFINvram(
        IN CONST CHAR16 *Name, IN CONST EFI_GUID &VendorGuid,
        IN UINT32 Attributes = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS,
        IN EFI_RUNTIME_SERVICES *Runtime = NULL
    );

    // 读取成功后缓冲区归调用者所有，须通过 FreePool(*Data) 释放。
    // 失败时 Data=NULL、Size=0、Attributes=0；最大读取长度为 64 KiB。
    EFI_STATUS Read(OUT UINT8 **Data, OUT UINTN *Size, OUT UINT32 *Attributes = NULL) const;
    // 写入非空二进制数据，默认拒绝覆盖已有变量。
    // 覆盖时要求属性匹配；查询后变量仍可能被其他写入者修改。
    EFI_STATUS Write(IN CONST VOID *Data, IN UINTN Size, IN BOOLEAN AllowOverwrite = FALSE) const;
    // 仅删除指定 Name/GUID 且属性匹配的变量，原样返回 EFI_NOT_FOUND。
    EFI_STATUS Delete() const;

private:
    CONST CHAR16 *_name;
    EFI_GUID _vendor_guid;
    UINT32 _attributes;
    NVRAMCommand _commands;
    EFI_STATUS _Validate(VOID) const;
    // 查询存在性、属性和长度，不限制变量内容的长度。
    EFI_STATUS _QueryInfo(OUT UINT32 *Attributes, OUT UINTN *Size) const;
};

#endif
