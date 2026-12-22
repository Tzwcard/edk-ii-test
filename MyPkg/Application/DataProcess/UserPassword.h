/** @file
  根据显式传入的 UserSecret 和盘标识派生 ATA User / TCG User1 密码。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef USER_PASSWORD_H_
#define USER_PASSWORD_H_

#include "../NVMe/NVMeCommand.h"

constexpr UINTN USER_SECRET_SIZE = 32;
constexpr UINTN USER_PASSWORD_SIZE = 32;
constexpr UINTN USER_PASSWORD_ITERATIONS = 1048576;

// Identity 使用唯一目标盘 ReadIdentity() 的输出，Model/Serial 已处理尾部填充。
// 直接使用字段内容，不再清洗或转换。
// OgNvmeSecret 为完整 32 字节二进制数据，必须提供；支持与 UserPassword 原地重叠。
// 失败时清零可写的 32 字节输出。
EFI_STATUS Gen_UserPassword(
    IN CONST UINT8 *OgNvmeSecret,
    IN CONST NVME_IDENTITY *Identity,
    OUT UINT8 UserPassword[USER_PASSWORD_SIZE]);

#endif
