# TPM：分层、策略、命令与返回值

用法见 [README.md](./README.md)。本文说明 `TPMCommand` / `TPMSecurity` / `TPMBlob` 的调用链、
命令字段、PCR 策略、记录格式和返回值。

## 1. 调用链与职责

```text
应用提供 EFI_TCG2_PROTOCOL、PCR 选择、秘密/记录缓冲区
  → TPMSecurity：Seal/Unseal、PolicyPCR、对象与会话生命周期
  → TPMCommand：BE 编码、SubmitCommand、响应边界/授权区解析
  → EFI_TCG2_PROTOCOL.SubmitCommand
  → 平台 TPM 驱动 → TPM 2.0
```

`TPMBlob` 独立负责 `TPM_SEALED_BLOB` 格式校验及记录编解码：
应用通过 `TPMBlob::Encode()` 保存 Seal 输出，通过 `TPMBlob::Decode()` 读取记录后交给 Unseal。
`TPMSecurity` 和编解码接口共用 `TPMBlob::IsValid()` 检查对象模板；
该检查不验证密码学真实性，`TPMBlob` 不发送 TPM 命令。

另有两条显式 PCR 操作路径：

```text
ReadPcr / ExtendPcr → TPMCommand → SubmitCommand
MeasureAndExtend   → TPMCommand → GetCapability + HashLogExtendEvent
```

高层私有继承命令层，只复用实现，不对外暴露任意命令拼装器。
对象约有两块 4096 字节通信缓冲区，不使用 new/delete、虚函数、异常或 STL。
同一对象只可顺序调用，退出启动服务前使用；构造只清零内存，析构不发送命令。
`EFI_TCG2_PROTOCOL` 由调用者提供。

## 2. 命令层的约定

### 能力与报文边界

原始命令操作先调用 GetCapability，要求 TPM 存在、命令和响应容量各至少 512，
本地上限各 4096；PCR 策略/操作还要求 active banks 包含 SHA256。
具体 PCR 的分配及操作权限由 TPM 验证。

线上整数为 Big Endian：

```text
UINT16 tag          = TPM_ST_NO_SESSIONS(0x8001) / TPM_ST_SESSIONS(0x8002)
UINT32 commandSize  = 整份命令长度，含10字节头
UINT32 commandCode
handles
[UINT32 authorizationSize + authorizationArea]  // 有会话时
parameters
```

发送前补写 commandSize。调用 `SubmitCommand(Tcg2, InputSize, Send, ResponseCapacity, Response)`；
UEFI 此接口没有单独的“实际返回长度”输出，本库解析 TPM 头中的 responseSize，
并要求它位于 10..ResponseCapacity，随后校验 tag、句柄类型、参数区、授权区和完整消费长度。
EFI 提交成功不表示 TPM_RC 成功。

无授权响应参数紧跟头/返回句柄；有授权响应先有 parameterSize，再有参数和授权响应区。
空密码授权响应要求空 nonce/HMAC；普通 SHA256 policy 响应要求 32 字节 nonce、空 HMAC。
解析器支持空密码授权和普通 SHA256 policy 会话。

### 重试和清零

- 普通命令仅对显式 `TPM_RC_RETRY`、`TPM_RC_YIELDED`、`TPM_RC_TESTING` 重试，
  最多 50 次，间隔 Stall(100000) 即 100 ms；没有 Stall 服务则失败。
- 认证、策略、传输错误不自动重试。
- **ExtendPcr 关闭全部重试**，三种 busy 返回也只提交一次，保留 RC 并返回 `EFI_NOT_READY`。
- MeasureAndExtend 只调用一次固件接口，不因错误、warning 或日志满而重放。
- 每次操作结束清零发送/响应缓冲区；Seal/Unseal 也清理 nonce、policy digest 和失败输出。
  输入秘密/成功输出归调用者，不会自动替调用者擦除。
- Raw RC 初始化为 `MAX_UINT32`：表示还没有可信的 TPM 响应码。

## 3. PCR 选择

`TPM_SHA256_SELECTION.Sha256Mask` 是一个非空 24 位集合：

| 示例 | mask | 意义 |
| --- | --- | --- |
| Single(0) | BIT0 | SHA256 PCR0 |
| Single(15) | BIT15 | SHA256 PCR15 |
| `{BIT7 | BIT15}` | 两个 bit | 同时匹配 SHA256 PCR7、PCR15 |

索引与 mask 是不同类型/参数语义：Seal/Unseal 用选择对象；ReadPcr/ExtendPcr 用单个索引。
mask=0、bit24 及以上均拒绝，单索引范围为 0..23，没有隐式默认 PCR0。
选择编码为：

```text
TPML_PCR_SELECTION.count = 1
  hash         = TPM_ALG_SHA256(0x000B)
  sizeofSelect = 3
  pcrSelect    = [mask低8位, mask中8位, mask高8位]
```

集合中 PCR 的组合由 TPM 按规范顺序计算，解封要求全部选定 PCR 匹配。
当前支持单个 SHA256 bank 的选择。

## 4. Seal / Unseal 的策略与对象

### 固定对象模板

- 父：owner hierarchy 下的确定性 RSA2048/AES128-CFB/SHA256 storage primary，
  模板属性 `0x00030472`，owner/parent 授权为空。
- 子：KEYEDHASH、nameAlg=SHA256、scheme=NULL，属性 `0x12`（fixedTPM | fixedParent）。
  **没有 userWithAuth**，不能用空对象口令绕过 policy。
- 子 authPolicy 为以下命令序列得到的 SHA256 policy digest：

```text
PolicyPCR(选择集合，当前或显式预期的 PCR 组合摘要)
  → PolicyCommandCode(TPM_CC_Unseal)
```

子对象密码没有提供给应用；owner 空密码只用于创建/加载父子对象，不用于替代 Unseal policy。
父对象名字也保存入记录，解封时必须与本机重建的父对象名字一致。

### Seal 流程

`Seal()` 使用当前 PCR 组合；`SealForPcrDigest()` 使用调用者提供的 32 字节预期组合摘要。
组合摘要为 `SHA256(按索引升序拼接的所选 PCR 预期值)`，单个 PCR15 为 `SHA256(B)`。

1. 验证输入及选择，清空输出 blob。
2. GetRandom 获取 32 字节 nonce；允许分次返回但必须有进展，拒绝零长度。
3. StartAuthSession：tpmKey=NULL、bind=NULL、TRIAL、SHA256、symmetric=NULL，
   生成试算会话；不加盐、不绑定、不加密参数。
4. PolicyPCR → PolicyCommandCode(Unseal) → PolicyGetDigest。
   当前状态模式传空 pcrDigest；预期状态模式传 32 字节 pcrDigest。
   显式预期摘要仅用于 TRIAL 会话，TPM 不要求封存时实际 PCR 与预期一致。
5. FlushContext 试算会话。
6. CreatePrimary 获取临时父句柄及 Name。
7. Create：封装 1–128 字节秘密，校验返回 public 模板及 authPolicy，
   返回 Public/Private blobs；Create 不保留已加载子句柄。
8. FlushContext 父对象；任一步或清理失败，输出 blob 清零。

Create 的 creationPCR 为空；释放策略由子对象的 authPolicy 指定。
真正的 PCR 约束在 child authPolicy 中。
两种封存接口均不修改 PCR，生成相同 TPMBlob v1 格式。
预期状态封存后的 Unseal 自检须在实际 PCR 达到目标值时执行。

### Unseal 流程

1. 验证 blob 结构及模板，要求调用者选择与 blob mask **完全相同**，否则不发 TPM 命令。
2. 重新 CreatePrimary 并比较 Name；不同返回 `EFI_SECURITY_VIOLATION`。
3. Load Public/Private，得到临时子句柄；这一步不释放明文。
4. 用真实 POLICY 会话读取当前 PCR 组合，重新建立 Unseal 命令约束。
   此路径始终传空 pcrDigest，由 TPM 计算当前值。
5. PolicyGetDigest 与 child public 中的 authPolicy 比较；不符直接失败，不发送 Unseal。
6. Unseal 用该 policy session 授权，TPM 再次强制检查策略。
7. 尝试清理 policy、child、parent，保留第一个 EFI 错误。
8. 失败清零调用者容量范围的输出；输出不足时保留所需 Size，其余失败 Size=0。

清理失败也会导致整体失败，即使明文刚才已返回，库仍将输出清零。
TPM_RC_PCR_CHANGED/策略失败等不触发重新封装、口令回退或自动修改 PCR。
不存在跨整个 Seal/Unseal 的 PCR 锁；并发测量变化应作为失败处理。

## 5. 使用的 TPM 2.0 命令

| 命令 | commandCode | 参数/作用 |
| --- | --- | --- |
| CreatePrimary | `0x131` | owner、空授权、固定父模板；返回临时父句柄和 Name |
| Create | `0x153` | 父句柄、秘密、policy-only public；返回 Public/Private |
| Load | `0x157` | 父句柄、Private/Public；返回子句柄 |
| Unseal | `0x15E` | 子句柄、policy session 授权；返回 TPM2B 明文 |
| FlushContext | `0x165` | 清理本次创建的会话/对象句柄，不操作持久句柄 |
| PolicyCommandCode | `0x16C` | session、Unseal 命令码 |
| StartAuthSession | `0x176` | nonce、TRIAL/POLICY、SHA256、无参数加密 |
| GetRandom | `0x17B` | 请求剩余 nonce 字节数；响应 TPM2B 长度可小于请求 |
| PCR_Read | `0x17E` | SHA256 单 PCR 选择 |
| PolicyPCR | `0x17F` | session、空或32字节 pcrDigest、完整 SHA256 选择集合 |
| PCR_Extend | `0x182` | PCR句柄、空PCR密码授权、一个SHA256 digest |
| PolicyGetDigest | `0x189` | session；返回32字节 policy digest |

`TPMCommand` 的 `_SendAdd*` 和 `_SubmitCommand` 是受保护实现，不向应用开放任意原始命令执行器。

## 6. PCR Read 与两种 Extend

### ReadPcr

发送无会话 PCR_Read，选择一个索引（报文共20字节）。响应解析：

```text
UINT32 pcrUpdateCounter
TPML_PCR_SELECTION pcrSelectionOut
TPML_DIGEST pcrValues
```

当前要求 selectionOut 为请求的单个 SHA256 PCR、3字节 bitmap；
digest count=1、digest长度=32、无尾部额外参数。
Digest 输出为 32 字节摘要，UpdateCounter 为可选的 TPM PCR 更新计数。
失败输出 Digest 清零、计数清零。该接口不会改变 PCR。

### ExtendPcr：输入已计算的 digest

报文65字节：

```text
header(tag=SESSIONS, commandCode=PCR_Extend)
UINT32 pcrHandle = 指定索引
UINT32 authorizationSize = 9
  sessionHandle=TPM_RS_PW
  nonce.size=0, sessionAttributes=0, hmac.size=0
UINT32 digestCount = 1
UINT16 hashAlg = SHA256
UINT8 digest[32]
```

输入是裸 digest，没有 TPM2B 长度前缀，也不会再哈希一次。
只修改指定索引的 SHA256 bank：`new = SHA256(old || digest)`。
要求成功响应参数区为空及空密码授权区格式正确。只发一次，不记录事件日志。

### MeasureAndExtend：输入要哈希的数据

这条路径不手工组 PCR_Extend，而是调用：

```text
EFI_TCG2_EVENT:
  Size = OFFSET_OF(Event) + EventDataSize
  HeaderSize = sizeof(EFI_TCG2_EVENT_HEADER)
  HeaderVersion = 1
  PCRIndex = 调用者索引
  EventType = 调用者类型（拒绝EV_NO_ACTION）
  Event[] = 调用者提供的非秘密、符合该类型的日志数据

Tcg2->HashLogExtendEvent(Tcg2, Flags=0, DataAddress, DataSize, Event)
```

要求 SHA256 active，固件负责哈希和扩展 active banks，当前数据非空、描述为1..256字节。
EventData 不一定等于 DataToHash；调用者必须保证格式和描述正确，不放 PIN/密钥。
对 SHA256 的效果为 `new = SHA256(old || SHA256(Data))`。
固件可同时影响其他 active banks，不应认为它和只写 SHA256 的 raw Extend 完全等价。

`EFI_VOLUME_FULL` 定义为已扩展但事件日志未全部写入。没有 raw TPM_RC 输出，
只检查 EFI_STATUS；不能因为日志失败重试。完整事件日志/bank 行为仍需目标固件验证。

### 阶段窗口的边界

库不自动把 A/B/C 写进 PCR，也不做 PCR Reset。
固定 digest 是阶段标记，不保密、不证明调用者身份；
依赖 Unlocker 必定先于 BootManager、最终推进不可绕过，以及选定 PCR 不可单独恢复。
API 支持 PCR16/23 不代表它们适合这种安全约束；必须结合平台复位权限选择。
PCR7 在 Linux 解锁时的状态也未必等于固件早期状态，工厂配置必须对齐实际阶段。

## 7. v1 记录格式（TPMSEAL1）

持久化格式的整数使用 Little Endian：

| offset | 长度 | 内容 |
| --- | --- | --- |
| 0 | 8 | ASCII `TPMSEAL1` |
| 8 | 4 | version=1 |
| 12 | 4 | headerSize=40 |
| 16 | 4 | policy-only flags=1（BIT0） |
| 20 | 4 | parentTemplateId=1 |
| 24/28/32 | 各4 | ParentName/Public/Private长度（含各自TPM2B前缀） |
| 36 | 4 | SHA256 PCR mask |
| 40起 | 可变 | ParentName、Public、Private依次拼接，无额外尾部 |

记录上限2200，ParentName当前必须36，Public/Private各不超过1024。
Decode 检查长度前缀、算法/模板、authPolicy长度、选择mask及精确总长；
成功返回结构体，失败清空输出，不保留部分对象。

Encode 只生成此 v1，Decode 只接受此 magic/version 和 policy-only 模板；
其他版本或 magic 一律拒绝。

这里没有外加记录加密/签名或防替换机制；TPM保护Private及对象策略不等于记录来源认证。
调用者仍需验证预期PCR选择、版本及应用记录来源，不盲信可读NVRAM中的元数据。

## 8. EFI_STATUS 与 TPM_RC

两者必须分开：EFI_STATUS 是整次 API 的最终结果。
TpmRc 只表示可信的原始响应码；本地解析/策略比较/清理失败时，
TpmRc 仍可能为 TPM_RC_SUCCESS，不能据此放行。

| EFI_STATUS | 当前含义 |
| --- | --- |
| SUCCESS | 整体成功（含应完成的清理），不代表调用者已完成持久化或阶段推进 |
| INVALID_PARAMETER | 坏指针、秘密大小、空/越界PCR选择、mask不一致、坏模板等 |
| UNSUPPORTED | 无TPM、容量不足、没有SHA256 bank；普通busy重试需要Stall但服务不存在等 |
| BAD_BUFFER_SIZE | 内部命令拼装超出边界 |
| BUFFER_TOO_SMALL | Encode/Unseal输出容量不足，Size给所需长度；也可能是TCG2原样错误 |
| COMPROMISED_DATA | 报文tag/长度/句柄/TPM2B/授权区异常，PCR读回选择异常，或记录不合法 |
| SECURITY_VIOLATION | 父Name不符或当前PCR policy digest与对象不同；通常不发Unseal |
| DEVICE_ERROR | 非成功TPM_RC、TCG2 warning规范化或设备错误；详查TpmRc |
| NOT_READY | 普通命令忙重试耗尽；或一次性Extend收到RETRY/YIELDED/TESTING |
| TIMEOUT 等其他错误 | TCG2/启动服务原样错误，不意味着没有副作用 |
| VOLUME_FULL | 仅测量扩展路径特有重要语义：PCR已扩展、日志失败，不重试 |

- TpmRc=`MAX_UINT32`：没有可信原始RC；例如参数/能力/传输/头校验失败。
- TPM错误原样保留，不把带session/parameter修饰的RC误当成EFI_STATUS。
- 清理尽量保留原TPM失败RC；后续清理也可能产生自己的RC，不能把它当完整命令历史。
- 原始 Extend 在成功后若响应格式解析失败，也可能已经改变 PCR；
  必须由上层决定如何中止/诊断，不能重复推进。
- Seal/Unseal 不吞掉清理错误，不写NVRAM、不重封、不改bank、不回退对象口令。

## 9. 测试与未验证项

- [wire mock](../../../tests/tpm-security-wire-test.cpp)：24个单PCR与多PCR mask，
  v1编解码、未知版本/magic拒绝、口令旁路模板拒绝、响应/记录变异、
  busy/传输/日志错误、一次性Extend。
- [私有swtpm测试](../../../scripts/test-tpm-security-swtpm.py)：PCR0/7/15/23，
  实测 `SHA256(old || digest)`、A→B Seal/Unseal→C拒绝、PCR7+15任一变化拒绝，
  未选PCR变化不影响；清理故障注入检查失败输出清零和剩余句柄清理；
  tpm2-tools重新计算policy并解封，空密码不能绕过。
- [隔离EFI fixture](../../../tests/tpm-security/Link.cpp)：DEBUG/RELEASE编译链接与生成，
  不运行EFI，不访问实际TPM。日志扩展目前只做mock。
- [TPM 2.0命令定义](../../../edk2/MdePkg/Include/IndustryStandard/Tpm20.h)、
  [TCG2接口定义](../../../edk2/MdePkg/Include/Protocol/Tcg2Protocol.h)。

没有访问物理TPM/磁盘/主板变量。目标固件PCR15初始化、事件日志、重启/S3、
Secure Boot切换及SealSecret/Unlocker全流程仍需另行集成验证。
