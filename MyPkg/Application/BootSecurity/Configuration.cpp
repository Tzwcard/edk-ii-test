/** @file
  非秘密的平台配置，默认关闭；不包含密钥算法或工厂材料。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "BootSecurity.h"

namespace {
CONST CHAR16 ApplicationVariableName[] = {
    'A', 'p', 'p', 'l', 'i', 'c', 'a', 't', 'i', 'o', 'n', 'I', 'n', 'f', 'o', 0};

} // namespace

BOOT_SECURITY_CONFIG GetBootSecurityConfig() {
    BOOT_SECURITY_CONFIG Config = {};
    Config.VariableName = ApplicationVariableName;
    Config.VariableGuid = {
        0xbd29e016, 0x764e, 0x4a58, {0x9d, 0x53, 0xd6, 0x4f, 0xe9, 0x53, 0xed, 0xab}};
    // TODO：配置目标平台 PCR15=A、EnterDigest、CloseDigest 和显式协议选择。
    // 以上参数与固件、量产流程确认后才能设置 Config.Configured=TRUE。
    return Config;
}
