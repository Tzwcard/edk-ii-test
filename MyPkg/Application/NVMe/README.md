# NVMe

## 目的

- 封装 NVMe 操作

**文档导航：** 本文说明接口与用法；[DESIGN.md](./DESIGN.md) 说明 NVMe/SSCP 调用链、
命令字段、TCG/ATA 组包、输出结构与状态码。

## TCG SSC 与 ATA Security 接口

ATA 安全接口使用 **ATA Device Server Password Security Protocol（0xEF）**，
通过 NVMe Admin Security Send / Security Receive 传输状态查询和密码安全操作。

接口分层如下：

- [NVMeCommand.h](./NVMeCommand.h) / [NVMeCommand.cpp](./NVMeCommand.cpp)：
  `Command` 提交、Security `Send`/`Receive`、Identify、对齐缓冲区、NVMe CQ/长度检查和 SSCP 传输适配。
  不依赖 TCG 库，不解析安全协议或决定解锁策略。
- [NVMeSecurity.h](./NVMeSecurity.h) / [NVMeSecurity.cpp](./NVMeSecurity.cpp)：
  共享协议列表查询、Discovery、TCG SSC 和 ATA Security 状态/解锁；借用 `NVMeCommand`。
- [TCGSecurity.h](./TCGSecurity.h) / [TCGSecurity.cpp](./TCGSecurity.cpp)：
  基于 SSCP 的 Opal/Pyrite User1 会话及 Global Range/MBR Done 命令。

### TCGSecurity 传输接口

`TCGSecurity` 使用 EDK II Opal 库建立和结束会话、执行 Global Range 更新，
并通过 TCG Core 库构造和解析 Global Range 查询及 MBR Done 命令。
Opal 库通过 `OPAL_SESSION.Sscp` 调用 `EFI_STORAGE_SECURITY_COMMAND_PROTOCOL`（SSCP）
的 `SendData` / `ReceiveData`，因此 `TCGSecurity` 以 SSCP 接口接入传输后端。

应用从目标控制器句柄取得固件提供的 `EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL`，
传给 `NVMeCommand`。`NVMeCommand` 在构造时填入内部 SSCP 的发送和接收回调，
通过 `GetSecurityCommandProtocol()` 返回该函数表。
`NVMeSecurity` 将此接口、MediaId=0、Discovery 的 BaseComId 和控制器 IoAlign 传给 `TCGSecurity`。

```text
TCGSecurity / EDK II Opal 库
  → TCGSecurity 对齐 SSCP
  → NVMeCommand SSCP 回调
  → NVMeCommand::Send / Receive
  → 固件 NVMe PassThru（Security Send 0x81 / Receive 0x82）
  → NVMe 控制器
```

两层 SSCP 均为对象内部的函数表，在构造时设置回调，供直接调用；
固件协议数据库中不安装这些适配对象。当前两层各自分配对齐中转缓冲区。
`NVMeCommand` 及其借用的固件 PassThru 接口须在 `TCGSecurity` 使用期间保持有效。

```cpp
NVMeCommand Commands(Controller);
NVMeSecurity Security(Commands); // Commands 必须比 Security 活得更久
```

### 调用示例

下面是供应用集成的独立调用片段。先由应用选定控制器并确认单盘策略；
`Controller` 是其 `EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *`。

```cpp
#include "NVMeSecurity.h"

NVMeCommand Commands(Controller);
NVMeSecurity Security(Commands);
NVME_IDENTITY Identity = {};
EFI_STATUS Status = Commands.ReadIdentity(&Identity);
if (Status != EFI_SUCCESS) {
    return Status;
}
if (!Identity.SecuritySendReceiveSupported) {
    return EFI_UNSUPPORTED;
}
NVME_SECURITY_PROTOCOLS Protocols = {};
Status = Security.ReadSecurityProtocols(&Protocols);
if (Status != EFI_SUCCESS) {
    return Status;
}
// 按应用选择分别查询，不因为一次查询失败就自动切换安全机制。
if (Protocols.TcgSscSupported) {
    NVME_TCG_DISCOVERY Discovery = {};
    Status = Security.ReadDiscovery(&Discovery); // 内部也会重新检查协议列表
    if (Status != EFI_SUCCESS) {
        return Status;
    }
}
if (Protocols.AtaSecuritySupported) {
    NVME_ATA_SECURITY_STATUS Ata = {};
    Status = Security.ReadAtaSecurityStatus(&Ata);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
}
```

明确选择 SSC 并取得正确的 User1 原始 PIN 后，解锁和 MBR Done 是两个独立操作：

```cpp
EFI_STATUS Status = Security.UnlockGlobalRangeUser1(Pin, PinSize);
if (Status != EFI_SUCCESS) {
    return Status; // 不自动重试、不改试 Admin1 或 ATA。
}
// 仅在应用要求结束 MBR Shadowing 且盘已预置 User1 Done 权限时调用。
// Status = Security.SetMbrDoneUser1(Pin, PinSize);
```

若应用明确选择 ATA 路径，调用 `Security.UnlockAtaUser(Password, 32)`；
不能把它当作 SSC 失败后的自动 fallback。PIN/密码及 TPM 解封材料的生命周期与清理由应用负责。

### 范围与调用边界

- 支持 Opal 1/2、Pyrite 1/2 的共同 User1 Global Range 解锁路径；不实现其他 SSC（包括 Opal Lite）。
  Pyrite 提供访问控制；介质加密能力由 `Discovery.LockingFeature.MediaEncryption` 表示。
- 调用者把已经选定的 `EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *` 传给 `NVMeCommand`，
  再把该对象传给 `NVMeSecurity`。
  构造函数不进行 I/O，不枚举、不自动挑第一块盘；“仅单个 NVMe”及目标盘确认由上层负责。
  多命名空间/多介质拓扑也必须由上层确认，本接口不把命名空间数量当作物理盘数量。
- 接口直接通过 NVMe Admin Security Send/Receive 适配 SSCP，不要求固件另外安装原生 SSCP。
  使用控制器级命令（NSID=0），遵守 `Mode->IoAlign`，检查 EFI 状态、NVMe CQ 和传输长度，
  使用完成后清零对齐中转缓冲区。仅可在 `ExitBootServices()` 前调用，借用协议须保持有效。
  同一控制器的操作由调用者串行化，不可并发调用或与其他安全会话交错。
- ATA 提供只读状态、显式 User 解锁及 Freeze Lock；不提供设置/禁用密码或擦除操作。
  EF 状态、解锁和冻结操作的实盘兼容性待验证。
  不尝试解除 Frozen，也不在 SSC 失败后自动改走 ATA，或从 ATA User 回退 Master。
- 不派生/保存 PIN，不操作 TPM、PCR、NVRAM 或 LUKS；这些仍由上层负责。
- 不修改密码、ACE、锁定使能、范围布局或 MBR Enable，不激活 Locking SP，不实现擦除、Revert 或 PBA 上传。
  没有自动 Admin1/SID 回退，不重试认证，不重发有副作用的 Set。

### API

#### NVMeCommand：基础命令层

| 接口 | 行为 |
| --- | --- |
| `Command()` | 同步提交 NSID=0 的 Admin 命令；当前限定 Identify、Security Send/Receive，最大 65536 字节，失败时 Transferred=0 |
| `Send()` / `Receive()` | 按协议号和 Specific 封装 NVMe Security 传输，不查询能力、不解析 payload、不重试 |
| `ReadIdentity()` | Identify Controller，返回 `NVME_IDENTITY`：去尾部空格且 NUL 结尾的 Serial/Model/Firmware，以及 Security Send/Receive 支持标志 |
| `GetSecurityCommandProtocol()` / `GetIoAlign()` | 提供借用的 SSCP 适配和控制器对齐要求，供 TCGSecurity 使用 |

`Send()` / `Receive()` 的 Specific 使用主机数值，例如 Discovery 为 `1`、ATA Unlock 为 `2`；
只有 SSCP 回调按 UEFI 接口约定处理字节序转换，安全层无需 `SwapBytes16()`。
基础层不会自动选择协议或操作；上层必须先确认能力。原始 `Command()` 的数据缓冲区不保证失败时清零，
接收端应检查返回状态和有效长度；身份读取和 `Receive()` 在有效参数下先清零输出。

#### NVMeSecurity：安全与 Discovery 层

| 接口 | 行为 |
| --- | --- |
| `ReadSecurityProtocols()` | 读取 `TCG_SECURITY_PROTOCOL_INFO`（0x00），分别返回是否宣告 0x01 TCG SSC、0xEF ATA Security |
| `ReadAtaSecurityStatus()` | 无认证读取支持协议列表，再读取 0xEF ATA 状态；返回支持、Enabled、Locked、Frozen、CountExpired 等 |
| `UnlockAtaUser()` | 显式发送 0xEF 的 Unlock 操作，随后重读状态验证；只使用 User 密码 |
| `ReadDiscovery()` | 先读支持协议列表并确认 0x01，再读取 Level 0 Discovery，返回 SSC、动态 BaseComId、锁定及 MBR 状态 |
| `ReadGlobalRangeUser1()` | 一次 User1 认证，Get Global Range 的 Read/WriteLockEnabled、Read/WriteLocked |
| `UnlockGlobalRangeUser1()` | 一次 User1 会话仅清除 ReadLocked/WriteLocked；Set/EndSession 成功后，Discovery 验证 LockingEnabled=1、Locked=0 |
| `SetMbrDoneUser1()` | 独立的一次 User1 会话，仅设置 MBRControl.Done=1，结束会话后通过 Discovery 验证 |
| `HasTcgResult()` / `GetLastTcgResult()` | 获取最近一次调用的会话/方法/传输诊断；以 API 返回的 `EFI_STATUS` 为最终结果 |

- PIN 为原始 1–32 字节，允许内嵌 NUL，不进行字符串转换，调用结束后不保留。
- SSC 与 ATA 共用 `ReadSecurityProtocols()` 的协议列表查询/解析，不直接试探未宣告的协议。
  `ReadDiscovery()` 只在 0x01 存在时继续，不存在则返回 `EFI_UNSUPPORTED`；
  `ReadAtaSecurityStatus()` 只在 0xEF 存在时继续，不存在则成功返回 `ProtocolSupported=FALSE`。
  列表读取/解析失败时两条路径均停止，不发送后续请求，不把错误当作“不支持”。
  每次查询重新读取列表，不缓存旧能力；0x00 协议列表与 0x01 的 Level 0 Discovery 是不同的线上命令。
- 每次认证操作前重新读取 Discovery；优先选择 `Opal2 > Opal1 > Pyrite2 > Pyrite1`，
  使用所选 SSC 的 BaseComId，在认证前完成能力选择。
- Discovery 不登录、不消耗 PIN 尝试；`Discovery.LockingFeature.Locked` 表示锁定范围的汇总状态。
  Discovery 限制为 4096 字节；声明更大的完整响应返回 `EFI_BUFFER_TOO_SMALL`，不使用截断结果。
- Locking SP 未启用时，认证操作返回 `EFI_NOT_READY`，不自动初始化。
  不支持的 SSC 返回 `EFI_UNSUPPORTED`；畸形、重复已知特征、无效 ComID、截断数据均拒绝。
- 安全层读接口输出仅在 `EFI_SUCCESS` 时有效，失败时清零。
  `ReadGlobalRangeUser1()` 需要认证，错误 PIN 可能消耗重试额度。
- User1 解锁需要 Global Range Set 权限；独立 Get API 另需对应 Get 权限。
  MBRControl.Done 需要单独的磁盘侧权限。
  缺少权限则直接返回失败，不改 ACE，也不尝试其他身份。
- Set 成功后，验证或 EndSession 仍可能失败；返回失败不代表磁盘没有变化，不自动回滚或重试。
  MBR Done 方法成功也不等于整个 API 成功，必须检查其最终返回值。

### ATA Device Server Password Security Protocol（0xEF）

- ATA 查询独立于 SSC Discovery；仅支持 ATA 的控制器也可调用，Frozen=1 时仍可读取状态。
- `ReadAtaSecurityStatus()` 先发 Security Receive，协议 `0x00`、Specific `0`，读取支持协议列表。
  若列表未宣告 `0xEF`，返回 `EFI_SUCCESS`，`ProtocolSupported=FALSE`，不继续发 ATA 请求。
  若宣告支持，再发协议 `0xEF`、Specific `0`，读取并验证 16 字节状态包（BE 长度字段为 14）。
- `Ata.ProtocolSupported` 表示协议列表宣告 `0xEF`；`Ata.SecurityFeature` 保存 ATA 状态响应字段，
  其中 `Supported` 对应 `S_SUPRT`。查询失败时返回错误且输出清零。
- `Ata.SecurityFeature.Supported=TRUE` 时，`SecurityFeature` 提供 Enabled、Locked、Frozen、
  CountExpired、EnhancedEraseSupported、MaximumSecurityLevel，以及协议原始编码的
  SecurityEraseTime、EnhancedSecurityEraseTime、MasterPasswordIdentifier。
  擦除相关字段只是能力信息，不提供对应操作。
- `UnlockAtaUser()` 接受恰好 32 字节原始密码，不做文本转换、截断或自动补齐。
  先查询状态：不支持返回 `EFI_UNSUPPORTED`，未启用返回 `EFI_NOT_READY`，
  已解锁返回 `EFI_ALREADY_STARTED`；仍锁定且 Frozen 或尝试次数耗尽时保守返回 `EFI_ACCESS_DENIED`。
- 解锁发送 NVMe Security Send，协议 `0xEF`、Specific 操作号 `2`。
  参数为 36 字节 Unlock 包：byte0 Reserved=0，byte1 bits7:1 Reserved=0、bit0 MSTRPW=0（User），
  bytes2–33 为32字节密码，bytes34–35 Reserved=0。
  密码包和对齐中转缓冲区使用后清零，无自动重发、无 Master 回退。
- 发送成功后重新查询，必须仍支持/启用且 `Locked=0` 才返回成功。
  发送或验证失败不代表没有状态变化；不回滚、不自动重试。

`FreezeAtaSecurity()` 发送协议 `0xEF`、Specific=`0x0005` 的无载荷 Freeze Lock，
并读回确认 `Frozen=1`。要求设备未锁定；已冻结时直接成功，不重发。
`UnlockAtaUser()` 只负责解锁和读回；Unlocker 在该调用成功后显式调用 Freeze。
Freeze 不使用密码，也不提供解除冻结接口，恢复条件由设备和平台规定。

### 上层顺序

```text
调用者选定控制器并确认单盘/能力
  → ReadIdentity / ReadDiscovery（无认证）
  → 上层推进 PCR15 A→B，解封并派生 User1 PIN
  → UnlockGlobalRangeUser1（Set/EndSession 后通过 Discovery 验证未锁定）
  → 按盘的 MBR 配置显式调用 SetMbrDoneUser1
  → 清理 PIN/秘密，上层保证 PCR15 B→C 后才交接
```

不把“未锁定”单独解释为 warm reboot，也不自动登录未知盘来探测重启原因。
是否跳过解锁由上层决定，跳过也不能绕过 PCR 阶段关闭。
完整 PCR/LUKS 约定见 [Application 总览](../README.md#pcr15-阶段与-luks2-策略)。

### 构建与验证

- C++17 freestanding，不使用 STL、异常、RTTI 或 new/delete；C++ 标志限定在使用者模块 INF。
- 完整安全接口需包含上述三组共六个文件及 `Util/ValueAccess.h/.cpp`，依赖 `MdePkg`、`SecurityPkg`，以及 `BaseLib`、
  `BaseMemoryLib`、`MemoryAllocationLib`、`DebugLib`、`UefiBootServicesTableLib`、
  `TcgStorageOpalLib`、`TcgStorageCoreLib`；Opal 库另需平台的 TimerLib 等映射。
  若仅使用 `NVMeCommand`，需其两个文件、`Util/ValueAccess.h/.cpp` 及 `MdePkg`、`BaseLib`、`BaseMemoryLib`、
  `MemoryAllocationLib`，不需要 `SecurityPkg` 或 TCG 库。
- Ubuntu-24.04 WSL：
  - `bash scripts/test-nvram-opal-migrate.sh`：严格编译、ASan/UBSan mock，使用真实 EDK Core token 构造/解析；
    NVMe、会话建立/结束和 Global Range Set 为 mock，不访问硬件。
  - `bash scripts/test-nvme-tcg-ssc-edk.sh`：隔离的 X64 GCC DEBUG/RELEASE 编译、真实 EDK Opal 库链接与 EFI 生成；
    测试入口不查找协议、不访问磁盘，不执行生成的 EFI。
- 尚未验证真实 Opal/Pyrite 硬盘、User1 MBR Done ACE 或 Shadow MBR 启动。
  ATA EF 状态/解锁也仅通过 mock 与隔离编译链接验证，未向物理盘发送命令。
  SealSecret/Unlocker 的流程与构建说明见 [BootSecurity](../BootSecurity/README.md)。

## 资料

- [TCG Storage Security Subsystem Class (SSC): Opal Version 2.30](https://medias.cdn.trustedcomputinggroup.org/production/TCG_Storage_Opal_SSC_v2_30_pub_f4e29a2c4b.pdf)
- [TCG Storage Security Subsystem Class: Pyrite Specification Version 2.01 Revision 1.00](https://medias.cdn.trustedcomputinggroup.org/production/TCG_Storage_Pyrite_SSC_v2p01_r1p00_pub_9fc9af0075.pdf)
- [A Quick Tour of NVM Express (NVMe)](https://metebalci.com/blog/a-quick-tour-of-nvm-express-nvme/)
- [Information technology - SCSI / ATA Translation - 4 (SAT-4)](https://ftp.hydata.com/Downloads/scsitools/scsitools.DRT/Resources/LOD_FactoryMadeLOD-Files/t10/sat4r06.pdf)
- [NVM Express® Base Specification Revision 2.4](https://nvmexpress.org/wp-content/uploads/NVM-Express-Base-Specification-Revision-2.4-Ratified-2026.07.31.pdf)
- [NVM Express® NVM Command Set Specification Revision 1.3](https://nvmexpress.org/wp-content/uploads/NVM-Express-NVM-Command-Set-Specification-Revision-1.3-Ratified-2026.07.31.pdf)
