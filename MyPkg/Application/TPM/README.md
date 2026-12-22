# TPM

## 目的

- 封装 TPM 操作

## 当前接口

用法见下文；组包、策略、记录格式和返回值详解见 [DESIGN.md](./DESIGN.md)。

| 文件 | 职责 |
| --- | --- |
| `TPMCommand.h/.cpp` | TCG2 传输、BE 组包/有界解析、能力检查、PCR Read、显式 Extend、固件测量扩展 |
| `TPMSecurity.h/.cpp` | 基于当前 SHA256 PCR 状态的 Seal/Unseal、临时资源清理 |
| `TPMBlob.h/.cpp` | `TPM_SEALED_BLOB`、格式常量、对象模板校验、记录 Encode/Decode；不访问 TPM |

**TPMBlob 持久化格式：** [DESIGN.md 第 7 节：完整字段偏移、长度和校验规则](./DESIGN.md#7-v1-记录格式tpmseal1)。
该格式由 `TPMBlob::Encode/Decode` 处理：40 字节头之后依次为 ParentName、Public、Private。

高层通过私有实现继承复用命令层，不向外暴露通用原始命令构造器，无虚函数/堆分配。
响应解析使用 `Util/ValueAccess` 的 `VALUE_READER`、`ReadBytes()`、
`ReadBe16()` 和 `ReadBe32()` 管理读取边界与位置；TPM 层负责 TPM2B 和授权区格式检查。

### 能力与边界

- 只使用 SHA256 bank，选择非空的 PCR0–23 子集；**没有默认 PCR0**。
  `TPM_SHA256_SELECTION::Single(15)` 表示 PCR15；
  `TPM_SHA256_SELECTION{BIT7 | BIT15}` 表示同时匹配 PCR7 和 PCR15。
  `Single()` 收到越界索引会生成无效空选择，Seal/Unseal 在 TPM I/O 前拒绝。
- Seal/Unseal 不自动 Extend、Reset、修改 bank、重封或尝试对象口令。
  子对象是 policy-only，策略为 `PolicyPCR(选择的当前状态) + PolicyCommandCode(Unseal)`。
- ExtendPcr 每次扩展一个指定 PCR 的 SHA256 bank，PCR 索引独立传入。
- 父对象使用确定的 owner 存储主密钥模板，owner/parent auth 要求为空。
  操作结束时释放临时对象和会话。
- 输入秘密为 1–128 字节二进制数据，不输出秘密日志。调用者拥有秘密和持久化缓冲区。
  明文参数通过标准 SubmitCommand 发送，当前会话未做参数加密，不能承诺抵御 TPM 总线嗅探。
- 顺序调用、退出启动服务前使用。构造/析构不访问 TPM；清理临时句柄发生在具体操作内部。

## 用法

`Tcg2` 由调用者定位并保证有效；
所有输入/输出缓冲区须保持有效且不要相互重叠。

### 按当前 PCR 状态 Seal

```cpp
#include "TPMSecurity.h"
#include "TPMBlob.h"
extern "C" {
#include <Library/BaseMemoryLib.h>
}

TPMSecurity Tpm;
TPM_SHA256_SELECTION Selection = TPM_SHA256_SELECTION::Single(15);
// 多 PCR 的写法：TPM_SHA256_SELECTION Selection{BIT7 | BIT15};
TPM_SEALED_BLOB Blob = {};
UINT32 TpmRc = MAX_UINT32;
EFI_STATUS Status = Tpm.Seal(Tcg2, Secret, SecretSize, Selection, &Blob, &TpmRc);
if (Status != EFI_SUCCESS) {
    return Status; // 不根据 TpmRc==0 就判断成功。
}

UINT8 Record[TPM_SEALED_RECORD_MAX];
UINTN RecordSize = sizeof(Record);
Status = TPMBlob::Encode(&Blob, Record, &RecordSize);
// 成功后由应用把 Record 的有效 RecordSize 字节写入 UEFI NVRAM。
```

Seal 绑定调用时的当前 PCR；立即自检时应保持相同 PCR 状态。

### 按预期 PCR 状态 Seal

`SealForPcrDigest()` 使用 trial session 建立预期策略，封存时实际 PCR 可以不同。
`ExpectedPcrDigest` 为所选 PCR 预期值按索引升序拼接后的 SHA256。
只选 PCR15 且预期值为 B 时，传入 `SHA256(B)`：

```cpp
extern "C" {
#include <Library/BaseCryptLib.h>
}
UINT8 ExpectedPcrDigest[TPM_SHA256_DIGEST_SIZE];
if (!Sha256HashAll(ExpectedPcr15B, TPM_SHA256_DIGEST_SIZE, ExpectedPcrDigest)) {
    return EFI_DEVICE_ERROR;
}
EFI_STATUS Status = Tpm.SealForPcrDigest(
    Tcg2, Secret, SecretSize, TPM_SHA256_SELECTION::Single(15),
    ExpectedPcrDigest, &Blob, &TpmRc);
```

`ExpectedPcr15B` 由平台约定的 `SHA256(A || EnterDigest)` 计算。
多 PCR 例如 PCR7+PCR15 时，组合摘要为 `SHA256(ExpectedPCR7 || ExpectedPCR15)`。
本接口不修改 PCR，也不执行 Unseal；实际 PCR 不匹配时 Unseal 仍失败。
USB 工厂流程在 C 封存到预期 B，下次启动的 Unlocker 在真实 B 解封验证。
记录格式保持 TPMBlob v1。

### Decode 与 Unseal

```cpp
TPMSecurity Tpm;
TPM_SEALED_BLOB Blob = {};
EFI_STATUS Status = TPMBlob::Decode(Record, RecordSize, &Blob);
if (Status != EFI_SUCCESS) {
    return Status;
}
UINT8 Plaintext[TPM_SECRET_MAX] = {};
UINTN PlaintextSize = sizeof(Plaintext);
UINT32 TpmRc = MAX_UINT32;
Status = Tpm.Unseal(Tcg2, &Blob, TPM_SHA256_SELECTION::Single(15),
                   Plaintext, &PlaintextSize, &TpmRc);
if (Status != EFI_SUCCESS) {
    return Status;
}
// 使用 Plaintext[0..PlaintextSize)，例如派生磁盘 PIN；不要打印。
ZeroMem(Plaintext, sizeof(Plaintext));
```

调用者明确传入预期选择，不能不加检查地信任记录中携带的 mask。
选择不一致在 TPM I/O 前返回 `EFI_INVALID_PARAMETER`；
当前 PCR 不符合策略返回失败，不自动重封、改绑或改试密码。
输出太小时返回 `EFI_BUFFER_TOO_SMALL`，Size 给出所需长度，容量范围内不返回明文。

### 读取 PCR

```cpp
UINT8 Digest[TPM_SHA256_DIGEST_SIZE];
UINT32 TpmRc = MAX_UINT32;
UINT32 UpdateCounter = 0;
EFI_STATUS Status = Tpm.ReadPcr(Tcg2, 15, Digest, &TpmRc, &UpdateCounter);
```

Digest 是 SHA256 bank 中该 PCR 的当前 32 字节值，UpdateCounter 是 TPM 的 PCR 更新计数。

### 已有 digest：直接 Extend

```cpp
UINT32 TpmRc = MAX_UINT32;
EFI_STATUS Status = Tpm.ExtendPcr(Tcg2, 15, FixedDigest32, &TpmRc);
```

`FixedDigest32` 必须是已有的 32 字节 digest，函数不会再哈希一次：

```text
PCR15_new = SHA256(PCR15_old || FixedDigest32)
```

只发送一次 TPM2_PCR_Extend，即使收到 RETRY/YIELDED/TESTING 也不自动重发。
该接口**不写固件事件日志**；若平台需要可重放日志，应协调厂商日志集成，或使用下一个接口。

### 阶段数据：哈希、记录事件并 Extend

```cpp
const CHAR8 Marker[] = "Unlocker.WindowClosed.v1"; // 非秘密，编码/长度必须固定
EFI_STATUS Status = Tpm.MeasureAndExtend(
    Tcg2, 15, Marker, sizeof(Marker) - 1, EV_EFI_ACTION,
    (const UINT8 *)Marker, sizeof(Marker)
);
```

- 该接口调用 `HashLogExtendEvent(Flags=0)`，由固件哈希 Data 并扩展 active banks，
  而不是把 Data 当作现成 digest；对 SHA256，公式为 `SHA256(old || SHA256(Data))`。
  **与 ExtendPcr 不能不加区分地互换**，工厂/量产必须统一所用路径。
- EventData 是日志描述，1–256 字节；应用负责符合所选 EventType 的格式，不得放秘密。
  EV_NO_ACTION 被拒绝，因为它不用于真正的 PCR 推进。
- 返回 `EFI_VOLUME_FULL` 表示 **PCR 已经扩展但日志失败**。不能因此重试；
  其他错误也不应默认解释成“PCR 完全未变”。
- 该路径没有原始 TPM_RC 输出。目标平台上实际事件日志和 bank 行为仍需验证。

### 与 A→B→C / LUKS2 设计的关系

```text
厂商在程序前初始化 PCR15 到 A
  → 应用显式 Extend 到 B
  → SealSecret Seal / Unlocker Unseal 主控材料，绑定 PCR15=B
  → Unlocker 使用材料后显式 Extend 到 C
  → Linux 三个分区共用 PCR7 + PCR15=C，不逐分区 Extend
```

库只提供原语，不自动执行这套状态机。所有交接分支（包括跳过磁盘解锁）仍由上层保证进入 C。
PCR16 等部分 PCR 可单独复位，不能因 API 接受其索引就认为适合不可回退阶段控制。

## 记录与构建

- 本接口从 **v1** 开始：magic 为 `TPMSEAL1`、version=1，
  40 字节头的 offset36 保存 SHA256 PCR mask。
  Encode/Decode 只处理这一种格式，拒绝未知 magic 和版本。
- 三组共六个文件及 `Util/ValueAccess.cpp` 一起加入调用者 INF，包含 `Util/ValueAccess.h`；依赖 `MdePkg`、`BaseMemoryLib`、
  `UefiBootServicesTableLib`。C++ 标志仅模块内设置
  `-std=c++17 -ffreestanding -fno-exceptions -fno-rtti`，无 STL/new/delete。
- 仅处理记录时使用 `TPMBlob.h/.cpp` 和 `Util/ValueAccess.h/.cpp`，
  依赖 `MdePkg`、`BaseMemoryLib`，无需 TCG2 协议或运行时服务。
- `bash scripts/test-tpm-security.sh`：严格编译、ASan/UBSan、20,000 次 codec/响应变异，
  私有 swtpm 的 PCR0/7/15/23 与 PCR7+15、扩展后拒绝、tpm2-tools 互操作、无口令旁路。
- `bash scripts/test-tpm-security-edk.sh`：隔离 X64 GCC DEBUG/RELEASE 编译、链接、EFI 生成，
  测试入口不执行 TPM 命令；不改正式 DSC、签名或 ISO 流程。
- **未访问物理 TPM、主板变量或磁盘**。日志扩展仅 mock 验证；未验证实际固件时序、
  PCR15 初始化、重启/S3 行为或上层完整启动流程。

## 资料

- https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf

## Basic

- 通过 TCG2 Protocol 发送的命令基本都要有：

| Type | Name | Description |
| :--- | :--- | :---: |
| TPMI_ST_COMMAND_TAG | tag | TPM_ST_SESSIONS<br>TPM_ST_NO_SESSIONS |
| UINT32 | commandSize | 命令长度 |
| TPM_CC | commandCode | 命令码 |

- 返回的命令都需要：

| Type | Name | Description |
| :--- | :--- | :---: |
| TPM_ST | tag | TPM2 成功时匹配会话/无会话模式；TPM 错误通常为 TPM_ST_NO_SESSIONS |
| UINT32 | responseSize | 返回长度 |
| TPM_RC | responseCode | 返回码 |

- 例如上述文档`129~130`页的`TPM2_GetRandom`，伪代码就是
``` C++
// Sender
command.tag         = TPM_ST_NO_SESSIONS;
command.commandSize = 12; // 10 字节公共头 + 2 字节请求参数
command.commandCode = TPM_CC_GetRandom;

UINT16      req_len = 32;

// 所有线上整数为 Big Endian，不能直接 memcpy 小端主机整数。
command.payload[0] = (UINT8)(req_len >> 8);
command.payload[1] = (UINT8)req_len;

// Comm
TCG2SubmitCommand(command, response);

// Receiver
response.tag;          // <- TPM_ST_NO_SESSIONS
response.responseSize; // <- 返回字节数
response.responseCode; // <- TPM_RC_SUCCESS: 成功
response.payload;      // TPM2B_DIGEST：先 BE16 实际长度，再是随机字节，可能少于请求值
```
