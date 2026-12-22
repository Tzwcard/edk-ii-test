# NVMe：命令、通信路径与返回值

用法见 [README.md](./README.md)。本文描述当前源码的具体行为，不表示所有盘或固件均已验证。
范围是 Identify、Opal/Pyrite 共用的 User1 解锁路径和 ATA EF 状态/User 解锁；
不包含普通块读写、改密、擦除、Revert、Locking SP 激活或 ACE 配置。

## 1. 三层结构与通信路径

```text
应用
  ├─ NVMeCommand.ReadIdentity
  └─ NVMeSecurity
       ├─ 协议列表 / Discovery / ATA EF → NVMeCommand.Send / Receive
       └─ TCG SSC → TCGSecurity
                     → TcgStorageOpalLib / TcgStorageCoreLib
                     → TCGSecurity 的对齐 SSCP 包装
                     → NVMeCommand 的 SSCP 适配
                     → NVMeCommand.Send / Receive
  → NVMeCommand.Command
  → EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL.PassThru
  → 固件 NVMe 驱动 → 控制器
```

- 调用者提供已经选定的控制器 PassThru；库不枚举、不自动选第一块盘。
- `EFI_STORAGE_SECURITY_COMMAND_PROTOCOL`（SSCP）在此是程序内提供的适配接口，
  底层调用 NVMe PassThru。
- `TCGSecurity` 本身只要求 SSCP；若独立用于原生 SSCP，MediaId/IoAlign 应来自匹配的设备。
  通过 `NVMeCommand` 适配时，MediaId 固定为 0。
- 全部限于 `ExitBootServices()` 前，同一控制器须串行操作。
  `NVMeSecurity` 借用 `NVMeCommand`，后者借用控制器协议，生命周期必须覆盖调用。
- 两层构造函数、析构函数不自动解锁。应用负责目标盘确认、PIN 派生、PCR/NVRAM 流程。

## 2. 基础层如何组成 NVMe 命令

### Command 的公共字段

`NVMeCommand::Command()` 当前只允许三个 opcode：

| 操作 | NVMe Admin opcode | 数据方向 | 当前用途 |
| --- | --- | --- | --- |
| Identify | `0x06` | 控制器 → 主机 | Identify Controller |
| Security Send | `0x81` | 主机 → 控制器 | TCG 方法包、ATA EF Unlock/Freeze |
| Security Receive | `0x82` | 控制器 → 主机 | 协议列表、Discovery、状态及方法响应 |

其余 opcode 返回 `EFI_UNSUPPORTED`。

```text
EFI_NVM_EXPRESS_COMMAND:
  Cdw0.Opcode = Opcode
  Nsid        = 0
  Cdw10       = 调用者给定
  Cdw11       = 调用者给定
  Flags       = CDW10_VALID / CDW11_VALID 等有效字段标记

EFI_NVM_EXPRESS_PASS_THRU_COMMAND_PACKET:
  QueueType      = NVME_ADMIN_QUEUE
  CommandTimeout = Timeout，单位 100 ns
  NvmeCmd        = &Command
  NvmeCompletion = &Completion
  TransferBuffer = 对齐中转缓冲区
  TransferLength = 请求字节数

Controller->PassThru(Controller, NamespaceId=0, &Packet, Event=NULL)
```

Event=NULL 表示同步调用。Flags 是 EDK PassThru 的字段有效性标记。
中转区按页分配，对齐为 `max(Mode->IoAlign, EFI_PAGE_SIZE)`；
IoAlign 为 0/1 可接受，大于 1 时必须是 2 的幂。

- 接收长度为 1–65536 字节；发送另允许 Size=0、Data=NULL 的无载荷命令，
  此时不分配中转缓冲区。失败时可写的 Transferred 输出为 0。
- Send 先复制输入；Receive/Identify 成功后才从中转区复制结果。
- 同时检查 PassThru 的 EFI_STATUS 和 NVMe Completion Queue 的 SCT/SC。
  EFI_SUCCESS 但 SCT/SC 非零仍返回 `EFI_DEVICE_ERROR`。
- 检查驱动回报长度：非空命令回报零、超过请求容量，或 Send 成功却少发，都返回 `EFI_COMPROMISED_DATA`。
  普通接收允许短响应，具体格式由上层再检查。
- 中转页用完清零释放；调用者自己的输入不被清零，原始 Command 的输出也不保证失败时清零。
- 原始 SCT/SC 没有单独对外返回的 getter，目前折叠为 EFI_STATUS，不能凭它重建具体 NVMe 错误码。

`GetSecurityCommandProtocol()` 返回对象内部 SSCP 的借用指针。
`GetIoAlign()` 返回 Mode->IoAlign；控制器或 Mode 为 NULL 时返回 1。
提交命令前由 `_ValidateController()` 检查控制器和对齐配置。

### Send / Receive 与字节序

调用者传入的 ProtocolSpecific 是主机数值：

```text
CDW10 = (SecurityProtocol << 24) | (ProtocolSpecific << 8)
CDW11 = 传输字节数
Flags = CDW10_VALID | CDW11_VALID
```

CDW10 的低 8 位保持 0，CDW11 的单位为字节。

| 请求 | Protocol | Specific | CDW10 示例 |
| --- | --- | --- | --- |
| 支持协议列表 | `0x00` | `0` | `0x00000000` |
| TCG Level 0 Discovery | `0x01` | `1` | `0x01000100` |
| TCG 会话包，假设 ComID=`0x1001` | `0x01` | `0x1001` | `0x01100100` |
| ATA EF 状态 | `0xEF` | `0` | `0xEF000000` |
| ATA EF Unlock | `0xEF` | `2` | `0xEF000200` |

SSCP 的 Specific 按接口约定传递字节序值；EDK Opal 库及 TCGSecurity 用
`SwapBytes16(ComId)` 调用 SSCP，`NVMeCommand` 的 SSCP 回调再转换回主机数值。
直接调用 `Commands.Send/Receive()` **不要再次 SwapBytes16**。

`Receive()` 先清零有效的调用者缓冲区，成功后 Transferred 给实际字节数；
原始 `Command()` 不替调用者选择正确 CDW10/CDW11，也不判断上层 payload 是否正确。

### 超时和轮询的实际边界

- `NVMeCommand::DefaultTimeout=50,000,000`，以 100 ns 为单位，即 5 秒。
  直接 Discovery/ATA/Identify 和自定义 TCG Get/MBR Set 使用这个量级。
- SSCP 回调保留调用者传来的 Timeout，不擅自改成默认值。
- **当前依赖的 EDK Opal 库**把 `TRUSTED_COMMAND_TIMEOUT_NS=5,000,000,000` 原样传给 SSCP。
  按 SSCP/本适配的 100 ns 单位，这相当于每次 I/O 500 秒，虽然上游注释写的是 5 秒。
- 自定义 `_Exchange()` 最多接收 500 次，待处理时 `Stall(10000)`（10 ms）。
  EDK 自己的 Trusted Receive 另有接收轮询。次数和延迟不是包含所有 I/O 阻塞时间的全局 deadline。
- 轮询是重新接收正在处理的响应，不是重发 Set，也不是重试 PIN。

## 3. Identify Controller

`NVMeCommand::ReadIdentity()`：

```text
opcode=0x06, NSID=0, CDW10=1（CNS=Identify Controller）, CDW11=0
Flags=CDW10_VALID, 请求4096字节
```

必须成功收到恰好 4096 字节，否则 `EFI_COMPROMISED_DATA`。

| NVME_IDENTITY 字段 | 数据来源 | 语义 |
| --- | --- | --- |
| Serial[21] | Identify 字节 4–23 | 20 字节 SN，去尾部空格/NUL，补结束符 |
| Model[41] | 字节 24–63 | 40 字节 MN，同上 |
| Firmware[9] | 字节 64–71 | 8 字节 FR，同上 |
| SecuritySendReceiveSupported | 字节 256 的 bit0 | OACS 是否宣告 Security Send/Receive |

这些标识不证明磁盘由本产品配发。NVMeSecurity 不隐式执行 Identify；
应用可像 README 示例那样先检查 OACS，再进入协议查询。

## 4. 协议列表与 Discovery

### ReadSecurityProtocols

先发 `Security Receive(Protocol=0x00, Specific=0, Size=512)`。
响应字节 6–7 是 BE 列表长度，字节 8 起是协议号列表。
至少需要 8 字节；声明的列表不得超过实际收到的剩余长度。

| 输出 | 含义 |
| --- | --- |
| TcgSscSupported | 列表出现 `0x01` |
| AtaSecuritySupported | 列表出现 `0xEF` |

未知协议忽略，不视为错误。两位都为 FALSE 也可以是一次成功的查询；
失败时整份输出清零，不能把失败解释成两种协议均不支持。

### ReadDiscovery

```text
ReadSecurityProtocols
  → 没有 0x01：EFI_UNSUPPORTED，不发 Discovery
  → Receive(Protocol=0x01, Specific=1, Size=4096)
  → ParseDiscovery
```

此查询无需认证。
帧头 `TCG_LEVEL0_DISCOVERY_HEADER` 为 48 字节；开头 BE32 长度不含自己的 4 字节长度字段。
每个特征头是 `BE16 FeatureCode, Version/Reserved, UINT8 Length`，Length 不含 4 字节特征头。

当前解析的特征：

| FeatureCode | 内容 |
| --- | --- |
| `0x0001` | TPer；要求 SyncSupported |
| `0x0002` | Locking；锁定与 MBR 状态 |
| `0x0200` / `0x0203` | Opal 1 / Opal 2；BaseComId 和 ComID 数量 |
| `0x0302` / `0x0303` | Pyrite 1 / Pyrite 2；BaseComId 和 ComID 数量 |

`Seen`/`NVME_TCG_DISCOVERY_SEEN_*` 用于特征描述符去重。
重复已知特征、短头、越界描述符、零 ComID/数量或 ComID 范围溢出返回 `EFI_COMPROMISED_DATA`。
声明响应超过本接口 4096 容量返回 `EFI_BUFFER_TOO_SMALL`；没有 TPer/Locking、
不支持同步/锁定或没有可用 SSC 返回 `EFI_UNSUPPORTED`。格式正确的未知特征跳过。
当前不通过描述符版本字段进行版本协商，不能据此承诺任意未来格式都兼容。

选择优先级 `Opal2 > Opal1 > Pyrite2 > Pyrite1`；只取优先级最高的 SSC 的 ComID。
不是认证失败后改用别的 SSC，ComID 也不是默认硬编码为 `0x1001`。

#### NVME_TCG_DISCOVERY 字段

| 字段 | 含义/来源 |
| --- | --- |
| Kind | 本次选择的 SSC 类型 |
| BaseComId / NumberOfComIds | 该 SSC 描述符的 BE16 字段，转为主机数值 |
| LockingFeature.LockingSupported / LockingFeature.LockingEnabled | Locking 特征数据首字节 bit0 / bit1 |
| LockingFeature.Locked | bit2，锁定范围的汇总状态 |
| LockingFeature.MediaEncryption | bit3，介质加密能力 |
| LockingFeature.MbrEnabled / LockingFeature.MbrDone | bit4 / bit5 |
| LockingFeature.MbrShadowSupported | 当前实现按 bit6=0 判断支持 MBR Shadowing |

未锁定不证明 warm reboot；这些位也不证明磁盘身份或可信初始化。

## 5. TCG SSC 会话与方法组包

### 通用会话

NVMeSecurity 的每个 SSC 操作先检查 PIN 长度 1–32，重新走协议列表和 Discovery，
要求 LockingEnabled；未启用返回 `EFI_NOT_READY`，不自动激活。

随后 `TCGSecurity::_StartUser1()` 调用 EDK：

```text
OpalStartSession(
    SP=LockingSP,
    Write=TRUE,
    HostChallenge=原始PIN字节,
    HostSigningAuthority=User1
)
```

Write=TRUE 是会话模式，不表示 Get 操作会修改表；不依赖可选的只读会话支持。
当前 EDK 实现设置 HostSessionId=1、ComIdExtension=0，并从 SyncSession 响应取得 TPerSessionId。
认证只尝试一次；错误 PIN 可能消耗磁盘重试限额，不作为未知磁盘探测手段。

TCG Core 构造器把方法组织为：

```text
ComPacket（ComID/Extension）
  → Packet（TPerSessionId、HostSessionId）
    → SubPacket
      → CALL InvokingUID MethodUID
        → 参数 token 列表
        → ENDOFDATA、方法结束结构
```

主要 UID，按线上字节顺序表示：

| 对象/方法 | UID |
| --- | --- |
| Locking SP | `00 00 02 05 00 00 00 02` |
| User1 Authority | `00 00 00 09 00 03 00 01` |
| Global Range | `00 00 08 02 00 00 00 01` |
| MBRControl | `00 00 08 03 00 00 00 01` |
| Get / Set | `00 00 00 06 00 00 00 16` / `00 00 00 06 00 00 00 17` |

线上使用 Security Protocol `0x01`、Specific=所选 ComID。会话建立、Global Range Set、
EndSession 使用 EDK Opal 库；Global Range Get 和 MBR Done Set 使用本地 Core token 构造。
这些小方法采用 512 字节传输块并补零，不支持任意大响应的分片聚合。

### ReadGlobalRangeUser1

```text
StartSession(User1)
  → Get(GlobalRange, CellBlock.StartColumn=5, EndColumn=8)
  → 解析四个命名列
  → EndSession
```

| 列 | TCG_SECURITY_GLOBAL_RANGE 字段 |
| --- | --- |
| 5 | ReadLockEnabled |
| 6 | WriteLockEnabled |
| 7 | ReadLocked |
| 8 | WriteLocked |

CellBlock 的 StartColumn/EndColumn 参数名编码分别为 3/4。
响应包含列号及 Boolean，允许四列重排，但不允许重复、遗漏、额外列或非 0/1 Boolean。
自定义交换检查 ComID、会话号、包长和 MethodStatus。
只有方法及 EndSession 都成功，才把完整输出交给调用者；失败时输出为全零。
此 Get 要求磁盘预先配置相应 User1 读取权限。

### UnlockGlobalRangeUser1

NVMeSecurity 调用 `TCGSecurity::UnlockUser1()`，结束会话后读取 Discovery：

```text
StartSession(User1)
  → Set(GlobalRange, Values={7:FALSE, 8:FALSE})
  → EndSession
  → 重新读取协议列表及 Level 0 Discovery
  → 要求 LockingEnabled=1 且 Locked=0
```

Values 参数名编码为 1。只修改列 7/8，不改变 Read/WriteLockEnabled、范围起点或长度。
只有认证、Set、EndSession 和 Discovery 读回均成功才返回成功；不依赖 Global Range Get。
读回仍锁定或 LockingEnabled 异常关闭时返回 `EFI_DEVICE_ERROR`，查询失败原样返回；
不会重发 Set，不改试其他认证身份或协议。保留 Set/EndSession 的 TCG 诊断结果。

独立 `TCGSecurity::UnlockUser1()` 只有 Set 和 EndSession，不读回。
这与 NVMeSecurity 的“解锁并验证”不能混为一谈。
独立 `TCGSecurity::UnlockAndVerifyUser1()` 仍在同一会话 Get 列 7/8 并严格验证；
它要求 User1 具有对应 Get 权限，正常 NVMe 解锁流程不调用该接口。
独立 Get 的响应可重排，但不能缺列、重复、额外返回列或使用非 Boolean 值。

### SetMbrDoneUser1

```text
Discovery：要求支持 MBR Shadowing
  → StartSession(User1)
  → Set(MBRControl, Values={2:TRUE})
  → EndSession
  → 重新协议列表 + Discovery，要求 MbrDone=1
```

只写 Done 列 2，不写 Enable 列 1。Done=1 表示结束当前 MBR Shadowing 阶段，
**不等于解锁 Global Range**。User1 必须事先拥有该列 ACE，不允许临时切换 Admin1 或改 ACE。

独立 `TCGSecurity::MbrDoneUser1()` 只执行方法及结束会话；
后续 Discovery 验证是 NVMeSecurity 提供的功能。
若验证失败，原 Set 可能已经成功，不自动回滚或重试。

### 会话清理与缓冲区

成功建立会话后，主操作失败也会尝试 EndSession。
主操作已经失败时，结束失败不替换其 EFI_STATUS；若主操作成功而结束失败，则整体失败。
上游库也可能在会话响应解析失败时执行自己的清理。

TCGSecurity 的 SSCP 包装与 NVMeCommand 都有对齐中转页，因此当前链路可能有两次中转分配；
中转页使用后清零，TCGSecurity 析构清理会话结构。
调用者负责清理 PIN/ATA 密码；上游库栈副本的清理取决于其实现。

## 6. ATA Device Server Password Security Protocol（0xEF）

ATA Device Server Password Security Protocol 使用协议号 `0xEF`，提供 ATA 密码安全功能。
本库通过 NVMe Admin Security Send（`0x81`）和 Security Receive（`0x82`）承载该协议。

依据 [NVMe Base 2.4 §5.2.28–5.2.29](https://nvmexpress.org/wp-content/uploads/NVM-Express-Base-Specification-Revision-2.4-Ratified-2026.07.31.pdf#page=480)，
Security Protocol（SECP）及 Security Protocol Specific（SPSP）采用 SPC-5 的定义，
传输长度采用 `INC_512=0` 的字节长度语义。`0xEF` 的操作号放在 CDW10 的 SPSP 字段，
操作参数放在传输缓冲区。

调用前要求 Identify Controller 的 OACS 宣告 Security Send/Receive，
且 Security Protocol Information（`0x00`）列表宣告 `0xEF`。
本库提供该协议的只读状态查询、User 密码解锁及 Freeze Lock。

### ReadAtaSecurityStatus

```text
ReadSecurityProtocols
  → 没有0xEF：EFI_SUCCESS，ProtocolSupported=FALSE，不发ATA请求
  → Receive(Protocol=0xEF, Specific=0, Size=16)
  → 验证实际16字节、BE16长度=14
```

| 响应字节 | 输出 |
| --- | --- |
| 0–1 | BE16 长度 14，不包含自己的 2 字节 |
| 2–3 | SecurityFeature.SecurityEraseTime，原始协议编码 |
| 4–5 | SecurityFeature.EnhancedSecurityEraseTime，原始协议编码 |
| 6–7 | SecurityFeature.MasterPasswordIdentifier，BE16 标识符 |
| 8 bit0 | SecurityFeature.MaximumSecurityLevel |
| 9 bit0 | SecurityFeature.Supported（S_SUPRT） |
| 9 bit1 / bit2 / bit3 | SecurityFeature.Enabled / SecurityFeature.Locked / SecurityFeature.Frozen |
| 9 bit4 / bit5 | SecurityFeature.CountExpired（PWCNTEX）/ SecurityFeature.EnhancedEraseSupported |

`NVME_ATA_SECURITY_STATUS.ProtocolSupported` 表示列表宣告 EF；
嵌套的 `SecurityFeature` 保存状态响应字段，`SecurityFeature.Supported` 对应 S_SUPRT。
Supported=FALSE 时 `SecurityFeature` 其余状态/时间/标识字段保持 0。
时间字段不擅自转换成秒或分钟，擦除能力也不意味着提供擦除 API。
这是无密码的只读查询，Frozen=1 时也可调用，且不依赖支持 SSC。

### UnlockAtaUser

先读取状态，按以下**实际检查顺序**决定是否发送：

1. Password 非空且长度恰好 32，否则 `EFI_INVALID_PARAMETER`。
2. 不支持 EF/ATA Security：`EFI_UNSUPPORTED`。
3. 未 Enabled：`EFI_NOT_READY`。
4. 已非 Locked：`EFI_ALREADY_STARTED`，不发送密码。
5. 仍 Locked 且 Frozen 或 CountExpired：保守返回 `EFI_ACCESS_DENIED`。

通过后按 [T10/08-075r0 §12.a.3.3、Table 9，第9页](https://www.t10.org/ftp/t10/document.08/08-075r0.pdf#page=9)
构造 36 字节 Unlock 包：

```text
byte 0       = 0（全部Reserved）
byte 1       = bits7:1 Reserved=0，bit0 MSTRPW=0（User；1表示Master）
byte 2..33   = 原始32字节密码，允许内嵌NUL
byte 34..35  = 0（全部Reserved）
```

当前只提供 User 解锁，故 MSTRPW 固定为0，保留位始终为0。

Unlock 参数表另见 [SAT-4 r06 §12.5.3.3 Table 198，印刷页240 / PDF第262页](https://ftp.hydata.com/Downloads/scsitools/scsitools.DRT/Resources/LOD_FactoryMadeLOD-Files/t10/sat4r06.pdf#page=262)
（2016-09-23 工作草案）。

调用 `Send(0xEF, 2, 36, Buffer)`；包用完清零，不做字符串转换、补齐、Master 回退或重发。
成功后重新读协议列表和状态，要求仍支持/启用且 Locked=0。
状态不符返回 `EFI_DEVICE_ERROR`；读回失败返回对应错误。
该解锁接口不解除 Frozen、不修改安全级别或密码，也不隐式执行 Freeze。

### FreezeAtaSecurity

1. 查询协议列表及 ATA 状态，确认支持 `0xEF` 和 ATA Security。
2. `Locked=1` 返回 `EFI_ACCESS_DENIED`；未锁定且已 `Frozen=1` 时直接成功。
3. 调用 `Send(0xEF, 5, 0, NULL)` 一次：NVMe Security Send，CDW10=`0xEF000500`、
   CDW11=0、TransferLength=0、TransferBuffer=NULL。
4. 成功后读回，要求仍支持该协议、`Locked=0`、`Frozen=1`，否则返回错误。

Freeze 无密码参数块；定义见 T10/08-075r0 §12.a.3.1 Table 7 的 `0005h`。
发送失败或超时不重试；读回失败也不重发。Freeze 的恢复条件由设备及平台规定。
Unlocker 在 `UnlockAtaUser()` 成功并验证 `Locked=0` 后显式调用本接口，
Freeze 失败上报业务错误，仍执行 PCR15 阶段关闭。

## 7. 如何理解返回值

### 三种状态不能混用

| 类型 | 来源 | 代表什么 |
| --- | --- | --- |
| `EFI_STATUS` | 本库 API 返回值 | 整个 API 的最终结果，调用者以它为准 |
| `TCG_RESULT` | EDK TCG 构造/解析/方法执行过程 | 构造/解析/执行辅助结果，不等于盘端 MethodStatus |
| `UINT8 MethodStatus` | 盘返回的 TCG 方法结果 | 方法是否被盘接受；不是 EFI_STATUS 或 NVMe SCT/SC |

`TcgResultSuccess` 可能伴随 MethodStatus=NOT_AUTHORIZED。
MethodStatus=SUCCESS 也可能伴随读回验证失败、EndSession 失败，因此不保证 API 成功。
ATA 路径没有 TCG MethodStatus，不能用 TCG 诊断判断 ATA 解锁。

### TCG_SECURITY_RESULT

| 字段 | 含义 |
| --- | --- |
| Result | 最近主阶段的 TCG_RESULT；验证 Get 可能覆盖此前 Set 的辅助结果 |
| MethodStatus | 最近相关方法状态；未取得状态时常用 `0xFF` 哨兵，不是成功 |
| EndResult | 独立 EndSession 的 TCG_RESULT，保留清理结果 |
| TransportStatus | SSCP 包装记录的传输/分配/轮询错误；成功值不代表整个 API 成功 |

这是一次调用的诊断快照，不是每个包的完整日志。EndSession 的后续传输失败也可能更新
TransportStatus；要保留完整历史需另外设计日志，当前没有该接口。
独立 TCGSecurity 应在调用操作后读取 GetLastResult；构造后的零初始化不证明执行成功。

NVMeSecurity 的 `HasTcgResult()`：

- FALSE：这次调用尚未进入 TCGSecurity（例如协议/Discovery 前置失败），或是查询/ATA 操作。
- TRUE：进入了 TCGSecurity 调用，不表示认证、方法或最终 API 成功。
- `GetLastTcgResult()` 返回内部借用引用，若要跨下一次操作保留，应复制结果。
  MBR Done 的读回 Discovery 不会抹掉之前保存的 TCG 诊断。

常用 TCG_RESULT 包括 Success、Failure、FailureNullPointer、FailureZeroSize、
FailureInvalidAction、FailureBufferTooSmall、FailureEndBuffer、FailureInvalidType；
枚举定义见 Core 库头文件，不要把其中 BufferTooSmall 直接当成 EFI_BUFFER_TOO_SMALL。

MethodStatus 中 `0x00=SUCCESS`、`0x01=NOT_AUTHORIZED`；后者映射为 `EFI_ACCESS_DENIED`。
SP_BUSY(0x03)、SP_DISABLED(0x05)、NO_SESSIONS_AVAILABLE(0x07)、
AUTHORITY_LOCKED_OUT(0x12) 等其他失败，当前一般折叠为 `EFI_DEVICE_ERROR`，
除非已有更具体的传输错误。**不会因为 Busy 或未授权而自动重新认证。**

### EFI_STATUS 对照

| 状态 | 当前可能产生它的位置 |
| --- | --- |
| `EFI_SUCCESS` | 对应 API 的成功；协议查询/ATA 状态查询也可以成功报告“不支持” |
| `EFI_INVALID_PARAMETER` | 空输出、无效控制器/函数表、PIN 长度、密码非32字节、空或超限传输、非0的适配 MediaId 等 |
| `EFI_UNSUPPORTED` | 未允许的原始 opcode、坏 IoAlign、没有0x01/可用SSC、不支持同步/锁定/MBR、ATA解锁能力缺失、轮询缺少Stall服务等 |
| `EFI_NOT_READY` | SSC Locking SP 未启用，或 ATA Security 未 Enabled |
| `EFI_ALREADY_STARTED` | ATA User 解锁时发现已不 Locked；SSC 解锁不使用这个快捷返回 |
| `EFI_ACCESS_DENIED` | TCG NOT_AUTHORIZED，或 ATA 仍锁定且 Frozen/CountExpired |
| `EFI_BUFFER_TOO_SMALL` | Discovery 声明响应超过4096容量；不是给调用者分配输出结构的通知 |
| `EFI_COMPROMISED_DATA` | NVMe传输长度异常、Identify长度不符、协议列表/Discovery/ATA状态包畸形等 |
| `EFI_OUT_OF_RESOURCES` | 对齐中转缓冲区分配失败 |
| `EFI_TIMEOUT` | 底层原样超时，或自定义 TCG 接收轮询耗尽；上游库的轮询失败也可能仅表现为DEVICE_ERROR |
| `EFI_DEVICE_ERROR` | 非零NVMe SCT/SC、warning规范化、未细分的TCG失败、读回仍锁定/未Done、会话结束失败等 |

其他 PassThru 错误可能原样返回。不是所有坏 TCG 响应都会返回 COMPROMISED_DATA：
Core 解析失败经 TCG_RESULT 映射后，常见最终结果是 DEVICE_ERROR。

### 输出与副作用边界

- Identity、协议列表、Discovery、ATA 状态、Global Range 输出仅在成功时有效，失败输出清零。
- 原始 Command 只保证可写的 Transferred=0；Receive 在有效参数下预先清零接收缓冲区。
- 发送成功不证明完成最终解锁验证；发送失败/超时也不证明盘完全未变化。
- 已解锁或已 Done 不会因为之后验证失败而自动撤销；库没有事务回滚。
- 不回退身份、不自动换协议、不改密码/ACE。应用若要再次调用，应明确知道自己正在重试什么。

## 8. 源码、规范与验证范围

- [NVMeCommand.cpp](./NVMeCommand.cpp)、[NVMeSecurity.cpp](./NVMeSecurity.cpp)、
  [TCGSecurity.cpp](./TCGSecurity.cpp)。
- [NVMe PassThru 定义](../../../edk2/MdePkg/Include/Protocol/NvmExpressPassthru.h)、
  [SSCP 定义](../../../edk2/MdePkg/Include/Protocol/StorageSecurityCommand.h)、
  [NVMe 命令定义](../../../edk2/MdePkg/Include/IndustryStandard/Nvme.h)。
- [TCG Core 常量](../../../edk2/MdePkg/Include/IndustryStandard/TcgStorageCore.h)、
  [Opal/Pyrite 描述符](../../../edk2/MdePkg/Include/IndustryStandard/TcgStorageOpal.h)、
  [TCG_RESULT 定义](../../../edk2/SecurityPkg/Include/Library/TcgStorageCoreLib.h)。
- [EDK Opal 会话及 Set 实现](../../../edk2/SecurityPkg/Library/TcgStorageOpalLib/TcgStorageOpalCore.c)。
- 规范入口和版本链接见 README 的“资料”，ATA EF 封包另可对照
  [AtaPassUtil PoC](../../ProofOfConcept/AtaPassUtil/AtaPassUtil.c)。
- [mock 测试](../../../tests/nvram-opal-migrate-test.cpp) 使用真实 Core token 构造/解析，
  但 NVMe、会话建立/结束及 Global Range Set 为 mock；独立 EFI 链接使用真实 EDK 库但不执行。

这些验证不证明真实硬盘的 User1 Get/Done 权限、EFI 下 ATA Frozen 行为、Shadow MBR 启动，
也不证明上层 PCR/Seal/Unseal 启动时序已集成。
