/** @file
  工厂 UserSecret 生成接口，仅供工厂程序使用。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef FACTORY_USER_SECRET_H_
#define FACTORY_USER_SECRET_H_

#include "../DataProcess/UserPassword.h"

// 输出完整 32 字节 og_nvme_secret；失败时清零可写的输出。
// Identity 使用唯一目标盘 ReadIdentity() 的输出，不重复处理字段文本。
EFI_STATUS
Gen_UserSecret(IN CONST NVME_IDENTITY *Identity, OUT UINT8 OgNvmeSecret[USER_SECRET_SIZE]);

#endif
