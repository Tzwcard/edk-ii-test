/** @file
  在 ExitBootServices 前提供单控制器 NVMe TCG SSC 及 ATA EF 状态查询和 User 解锁。
  构造函数不执行 I/O；不枚举设备、不修改凭据、不派生密钥、不访问 TPM 或 NVRAM。
  通过 TCGSecurity 建立 Opal/Pyrite User1 会话，不进行认证回退或重试。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef NVME_SECURITY_H_
#define NVME_SECURITY_H_

#include "NVMeCommand.h"
#include "TCGSecurity.h"

enum class NVME_TCG_SSC_KIND : UINT8 {
    None, Opal1, Opal2, Pyrite1, Pyrite2
};

struct NVME_SECURITY_PROTOCOLS {
    BOOLEAN TcgSscSupported;      // 存在 0x01
    BOOLEAN AtaSecuritySupported; // 存在 0xEF
};

struct NVME_TCG_DISCOVERY {
    NVME_TCG_SSC_KIND Kind;
    UINT16 BaseComId;
    UINT16 NumberOfComIds;
    struct {
        BOOLEAN LockingSupported;
        BOOLEAN LockingEnabled;
        BOOLEAN Locked;
        BOOLEAN MediaEncryption;
        BOOLEAN MbrShadowSupported;
        BOOLEAN MbrEnabled;
        BOOLEAN MbrDone;
    } LockingFeature;
};

struct NVME_ATA_SECURITY_STATUS {
    BOOLEAN ProtocolSupported; // 协议列表宣告支持安全协议 0xEF
    struct {
        BOOLEAN Supported;     // S_SUPRT
        BOOLEAN Enabled;
        BOOLEAN Locked;
        BOOLEAN Frozen;
        BOOLEAN CountExpired; // PWCNTEX
        BOOLEAN EnhancedEraseSupported;
        BOOLEAN MaximumSecurityLevel;
        UINT16 SecurityEraseTime;
        UINT16 EnhancedSecurityEraseTime;
        UINT16 MasterPasswordIdentifier;
    } SecurityFeature;
};

class NVMeSecurity {
public:
    // 借用所选控制器的命令传输对象，其生命周期必须覆盖本对象。
    // 调用者负责执行单控制器/单盘策略；构造函数不执行 I/O。
    explicit NVMeSecurity(IN NVMeCommand &Commands);
    NVMeSecurity(const NVMeSecurity&) = delete;
    NVMeSecurity& operator=(const NVMeSecurity&) = delete;

    // 查询 Security Protocol Information（0x00）支持的协议列表。
    // 无需认证，忽略未知协议；失败时输出清零。
    EFI_STATUS ReadSecurityProtocols(OUT NVME_SECURITY_PROTOCOLS *Protocols);
    // 只读查询协议列表和 ATA 安全协议 0xEF 状态，无需 PIN。
    // 独立于 SSC 支持情况，Frozen=1 时仍可查询。
    // 成功且 ProtocolSupported=FALSE 表示已确认协议未宣告；
    // 错误不能解释为不支持或已解锁。失败时输出清零。
    EFI_STATUS ReadAtaSecurityStatus(OUT NVME_ATA_SECURITY_STATUS *Ata);
    // 显式执行 EF 操作 2，以 ATA User 密码解锁，然后读回状态。
    // 密码必须为完整的 32 字节原始数据，不补齐、不转换、不回退到 Master。
    // Frozen/CountExpired 时拒绝操作，不解除冻结、不自动重试。
    EFI_STATUS UnlockAtaUser(IN CONST UINT8 *Password, IN UINT32 PasswordSize);
    // EF 操作 5：Freeze Lock，无密码、无载荷；仅在未锁定时发送一次。
    // 已冻结时直接成功；否则发送后读回确认 Frozen=TRUE，不重试。
    EFI_STATUS FreezeAtaSecurity();
    // 先通过协议 0x00 确认支持 0x01，再读取 Level 0 Discovery。
    // 未宣告 0x01 时返回 EFI_UNSUPPORTED，不发送 Discovery；失败时输出清零。
    // 按 Opal2 > Opal1 > Pyrite2 > Pyrite1 选择能力，不进行认证身份回退。
    EFI_STATUS ReadDiscovery(OUT NVME_TCG_DISCOVERY *Discovery);
    // 仅尝试认证一次；错误 PIN 可能消耗硬盘的密码尝试额度。
    // 不得用于无风险探测目标盘身份或证明发生了热重启。
    EFI_STATUS ReadGlobalRangeUser1(
        IN CONST UINT8 *Pin, IN UINT32 PinSize, OUT TCG_SECURITY_GLOBAL_RANGE *Range
    );
    // User1 会话中仅清除 ReadLocked/WriteLocked；Set 和 EndSession 均成功后，
    // 重新 Discovery，要求 LockingEnabled=TRUE、Locked=FALSE；不依赖 Global Range Get。
    // 不修改锁定使能、范围几何参数、凭据或 MBR Done。
    EFI_STATUS UnlockGlobalRangeUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize);
    // 独立的显式操作，完成后通过无需认证的 Discovery 验证。
    // 要求预先配置 User1 ACE；不尝试 Admin1，也不修改 ACE。
    EFI_STATUS SetMbrDoneUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize);

    // 仅对应最近一次公开接口调用；HasTcgResult 区分认证前失败
    // （例如 Discovery 失败）与方法/会话失败。
    BOOLEAN HasTcgResult() const;
    CONST TCG_SECURITY_RESULT &GetLastTcgResult() const;

private:
    NVMeCommand &_commands;
    TCG_SECURITY_RESULT _last_tcg;
    BOOLEAN _has_tcg;

    VOID _ResetResult();
    EFI_STATUS _Prepare(
        IN CONST UINT8 *Pin, IN UINT32 PinSize, OUT NVME_TCG_DISCOVERY *Discovery
    );
};

#endif
