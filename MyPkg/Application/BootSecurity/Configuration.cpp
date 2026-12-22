/** @file
  手动启动测试配置；不包含密钥算法或工厂材料。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "BootSecurity.h"
extern "C" {
#include <Library/BaseMemoryLib.h>
}

namespace {
CONST CHAR16 ApplicationVariableName[] = {
    'A', 'p', 'p', 'l', 'i', 'c', 'a', 't', 'i', 'o', 'n', 'I', 'n', 'f', 'o', 0};

} // namespace

BOOT_SECURITY_CONFIG GetBootSecurityConfig() {
    BOOT_SECURITY_CONFIG Config = {};
    Config.VariableName = ApplicationVariableName;
    Config.VariableGuid = {
        0xbd29e016, 0x764e, 0x4a58, {0x9d, 0x53, 0xd6, 0x4f, 0xe9, 0x53, 0xed, 0xab}};
    // TODO（量产）：改为目标固件初始化后的 PCR15=A；当前 A 为全零，仅供手动启动测试。
    // Config 零初始化已将 ExpectedPcrA 设为 32 字节零；运行前须读回 PCR15 确认。
    // TODO（量产）：确认并固定正式阶段标签，以下为测试标签 SHA256 的原始摘要。
    CONST UINT8 EnterDigest[32] = { // SHA256("PunchOS-PCR15-Test-Enter-v1")
        0xd9, 0x64, 0x0f, 0xde, 0x92, 0x3e, 0xc5, 0x4e,
        0x54, 0x8d, 0xf5, 0x94, 0x93, 0xca, 0x55, 0x4f,
        0x6f, 0x8b, 0x4c, 0xd6, 0xef, 0xee, 0xd6, 0xa3,
        0xcb, 0xb8, 0xb7, 0x3d, 0x24, 0x63, 0x33, 0xf1
    };
    CONST UINT8 CloseDigest[32] = { // SHA256("PunchOS-PCR15-Test-Close-v1")
        0xc6, 0x6b, 0x27, 0x2b, 0x8f, 0xff, 0xd6, 0xe3,
        0x79, 0x9c, 0xe4, 0xf3, 0x73, 0x41, 0xe7, 0xb9,
        0xf3, 0xf5, 0x36, 0xf5, 0xdb, 0xa1, 0x21, 0x06,
        0x48, 0x9c, 0x18, 0xdb, 0x6a, 0xa5, 0xa1, 0x60
    };
    CopyMem(Config.EnterDigest, EnterDigest, sizeof(EnterDigest));
    CopyMem(Config.CloseDigest, CloseDigest, sizeof(CloseDigest));
    Config.DiskSecurity = BOOT_DISK_SECURITY::Auto; // Opal > Pyrite > ATA Security
    // TODO（量产）：完成固件 BootManager 前不可绕过的集成及验证后，再启用正式配置。
    // 当前启用测试：首次 Unlocker 建立 C 后运行 SealSecret；下次启动从 A 运行 Unlocker。
    Config.Configured = TRUE;
    return Config;
}
