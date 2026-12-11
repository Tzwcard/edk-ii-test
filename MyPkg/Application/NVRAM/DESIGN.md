# UEFI NVRAM：原理、调用流程与返回值

用法见 [README.md](./README.md)。本文描述当前实现，不引入新格式或启动策略。
这里的 NVRAM 是 **UEFI Variable Services**，不是 NVMe 控制器内存或磁盘上的保留分区。

## 1. 通信路径

```text
应用：确定 Name、VendorGuid、属性、记录内容及允许的操作
  → UEFINvram：绑定变量身份，检查大小/覆盖/属性，负责分配式读取
  → NVRAMCommand：参数检查、服务转发、warning 规范化
  → EFI_RUNTIME_SERVICES.GetVariable / SetVariable
  → 平台固件的变量实现
  → 固件管理的持久化存储
```

没有 NVMe opcode、TCG 包或网络通信。`EFI_RUNTIME_SERVICES` 是服务表，不是通过
`LocateProtocol()` 查找的设备协议；默认从 `UefiRuntimeServicesTableLib` 的 `gRT` 借用。
也可显式注入服务表以做 mock。

固件可能通过 SMM、FTW、SPI Flash 等机制实现变量存储；**本库不选择或直接调用这些机制**，
断电时的数据保存和恢复行为取决于目标固件，须在实机验证。

### 变量身份与属性

| 输入 | 含义 |
| --- | --- |
| `Name` | 非空、NUL 结尾的 CHAR16 变量名；借用指针，不复制字符串 |
| `VendorGuid` | 与 Name 一起构成变量身份；UEFINvram 构造时复制 GUID |
| `NV` / `EFI_VARIABLE_NON_VOLATILE` | 请求非易失保存，不等于本库拥有独立的物理分区 |
| `BS` / `EFI_VARIABLE_BOOTSERVICE_ACCESS` | 启动服务阶段可访问 |
| `RT` / `EFI_VARIABLE_RUNTIME_ACCESS` | 变量具有运行时访问属性；本库自身仍限定在退出启动服务前使用 |

`NV | BS` 不是访问者身份认证。其他允许执行的 EFI 程序也可能读到它；
不能把属性、变量名、GUID 或二进制 blob 的不易辨认当作保密保证。
Secure Boot-off 删除策略、PCR 阶段关闭及 TPM 保护由应用层负责。

## 2. 底层 NVRAMCommand

### GetVariable

接口：

```text
GetVariable(Name, Guid, Attributes?, &Size, Data?)
  → Runtime->GetVariable(Name, &GuidCopy, &LocalFlags, &Size, Data)
```

- Size 是 in/out：输入缓冲区容量，输出实际长度或 `EFI_BUFFER_TOO_SMALL` 时的所需长度。
- `Data=NULL, Size=0` 是探测；本接口拒绝 `Data=NULL` 却传非零容量。
- Attributes 可为 NULL。传给固件的属性参数使用本地变量，只有成功或
  `EFI_BUFFER_TOO_SMALL` 时才复制到调用者输出；其他失败时调用者属性保持为 0，Size 清为 0。
- 本层不分配、不重试、不限制为 64 KiB，也不验证记录内容。
- 调用者自己的数据缓冲区在失败时**不保证清零**；只能按状态和有效长度使用。
- 固件的 warning（非成功但 `EFI_ERROR()` 为 FALSE）统一转成 `EFI_DEVICE_ERROR`。

正常的两次调用：

```text
Size=0, Data=NULL
  → EFI_BUFFER_TOO_SMALL, Size=N
调用者准备 N 字节缓冲区
  → EFI_SUCCESS, Size=M（实际长度；还须检查 M 是否合理）
```

`EFI_BUFFER_TOO_SMALL` 在这里是容量协商结果，不应一律当作设备损坏。

### SetVariable

```text
SetVariable(Name, Guid, Attributes, Size, Data)
  → Runtime->SetVariable(Name, &GuidCopy, Attributes, Size, Data)
```

- Data 非空、Size 非零；Attributes 原样传给固件验证。
  调用者须遵循 UEFI 属性语义，包括零访问属性可能触发删除的语义。
- 本层不探测旧值、不比较旧属性，也没有 64 KiB 上限。应用应优先使用上层 Write。
- 正常只发一次 Set；保留固件错误，warning 转为 `EFI_DEVICE_ERROR`。
- 不读回、不回滚、不自动改属性、不自动改为删除再创建。

### DeleteVariable

```text
DeleteVariable(Name, Guid)
  → Runtime->SetVariable(Name, &GuidCopy, Attributes=0, Size=0, Data=NULL)
```

这是 UEFI 变量的删除调用，不是写入“空记录”。本层没有属性匹配保护；
应用应使用 `UEFINvram::Delete()`。同样只调用一次。

## 3. 上层 UEFINvram

构造参数为 `Name, Guid, Attributes, Runtime`，默认属性 `NV | BS`，
Runtime 省略或为 NULL 时借用构造时的 gRT。
对象内部持有 NVRAMCommand，读写删除均经它转发。
Name 和借用的运行时服务表须在对象使用期间有效，GUID 按值保存。构造/析构不发命令。
配置只接受 `NV | BS` 和 `NV | BS | RT`，不提供 authenticated/append 写格式。

### Read：探测、分配、重试

```text
清空可写的调用者输出，检查参数与构造配置
  → _QueryInfo：GetVariable(Data=NULL, Size=0)，查询属性和长度
  → Read 检查 1 <= Needed <= 65536
  → AllocatePool(Needed)
  → GetVariable(Data=Buffer, Size=Allocated)
      ├─ SUCCESS 且 0 < Actual <= Allocated：交出 Buffer 所有权
      ├─ BUFFER_TOO_SMALL：清零并释放 Buffer，重新探测
      └─ 其他失败/畸形成功：清零并释放，返回错误
```

- 最多三轮；每轮都重新探测，不盲信上一次失败返回的长度。
- 第三轮仍增长，返回 `EFI_ABORTED`；分配失败返回 `EFI_OUT_OF_RESOURCES`。
- 查询确认长度为 0 或超过 64 KiB：Read 返回 `EFI_BAD_BUFFER_SIZE`。
- 元信息查询接受 `EFI_BUFFER_TOO_SMALL` 且长度非零，或 `EFI_SUCCESS` 且长度为零。
  返回状态与长度不一致时返回 `EFI_COMPROMISED_DATA`。
  数据读取成功但长度为 0/超过分配容量时也返回 `EFI_COMPROMISED_DATA`。
  这是本模块拒绝空值/异常响应的规则，不代表所有 UEFI 变量类型都不能为空。
- Read 不强制实际属性与构造属性一致；它将实际属性交给上层检查。
  构造属性仍需合法，不因这是只读操作而接受不支持的配置。

#### Read 输出

| 输出 | 成功 | 失败 |
| --- | --- | --- |
| `Data` | 新分配的二进制缓冲区，由调用者 FreePool | 可写时置 NULL，不返回部分数据 |
| `Size` | 实际字节数，不含额外的字符串结束符语义 | 可写时置 0 |
| `Attributes` | 固件返回的实际属性；可省略 | 可写时置 0 |

数据不是字符串，允许内嵌 NUL。成功缓冲区不会由库继续持有；
如内容敏感，调用者在释放前负责清零。

### Write：创建与覆盖

```text
检查 Data/Size（1..65536）和构造配置
  → _QueryInfo
      ├─ NOT_FOUND：允许创建
      ├─ 已存在，AllowOverwrite=FALSE：ALREADY_STARTED，不 Set
      ├─ 已存在，允许覆盖，但属性不同：ACCESS_DENIED，不 Set
      ├─ 已存在，允许覆盖，属性相同：允许 Set
      └─ 查询错误/畸形响应：停止，不 Set
  → Commands.SetVariable(Name, Guid, 配置属性, Size, Data)
```

`Write(..., TRUE)` 是显式授权，不是库收到错误后的 fallback。
覆盖只做一次 Set，没有 delete-before-write。返回成功仅表示 Set 成功；
库不提供持久化屏障或自动读回验证，示例验证函数在 README。

### Delete：先检查再删除

```text
检查构造配置
  → _QueryInfo
      ├─ NOT_FOUND 或其他错误：原样返回，不 DeleteVariable
      ├─ 属性不相同：ACCESS_DENIED
      └─ 属性相同：Commands.DeleteVariable(Name, Guid)
```

元信息查询不限制已有变量的长度；空值或超过 64 KiB 的变量仍可在属性匹配后删除。
Write 同样只限制新写入数据的长度，不限制被覆盖变量的长度。
库没有 ForceDelete 或“删除所有本 GUID 变量”操作。

## 4. EFI_STATUS 的解释

下表覆盖本模块主动产生的结果及常见固件结果；其他固件错误也可能原样返回，
不能把表外错误改解释成成功、变量不存在或数据为空。

| 状态 | 本模块中的含义 | 调用者处理边界 |
| --- | --- | --- |
| `EFI_SUCCESS` | 对应层的操作完成；Raw Get 成功读到数据，Write/Delete 的服务调用成功 | 仍需检查记录格式/完整性；成功不代表有密码学认证 |
| `EFI_BUFFER_TOO_SMALL` | 底层 Get 的容量不足，Size 给出所需长度 | 上层 Read 内部处理；底层调用者自己准备缓冲区 |
| `EFI_NOT_FOUND` | 固件报告这个 Name/GUID 不存在，或读取过程中消失 | Write 仅在探测时用它决定创建；Read/Delete 不伪装成成功 |
| `EFI_ALREADY_STARTED` | Write 发现已有变量，但未明确允许覆盖 | 不自动覆盖或删除 |
| `EFI_ACCESS_DENIED` | 上层 Write/Delete 发现旧属性与配置不同；也可能是固件原样错误 | 查清原因，不更换 GUID/属性强行尝试 |
| `EFI_INVALID_PARAMETER` | 空 Name、坏输出指针、不支持的上层属性、空/超限上层写、底层空写等 | 修正调用；不是“变量不存在” |
| `EFI_UNSUPPORTED` | 所需 GetVariable/SetVariable 服务未提供 | 停止，不改走其他存储 |
| `EFI_BAD_BUFFER_SIZE` | Read 查询得到 0 或超过 64 KiB 的长度 | 本地读取长度限制；其他固件错误仍原样上报 |
| `EFI_COMPROMISED_DATA` | 探测/读取返回本模块不能接受的“成功”结果或长度 | 不使用部分内容 |
| `EFI_OUT_OF_RESOURCES` | 本地分配失败，或固件写入资源/容量不足 | 不默认删除旧值腾空间 |
| `EFI_ABORTED` | 上层 Read 三轮后仍报告增长 | 可由上层决定是否重新发起一次独立读取 |
| `EFI_DEVICE_ERROR` | 固件设备错误，或本层把 warning 规范化为错误 | 写/删可能已发生，不自动重试 |
| `EFI_WRITE_PROTECTED`、`EFI_SECURITY_VIOLATION` 等 | 固件策略拒绝，原样上报 | 本库不解除保护、不绕过认证 |

本库的失败输出清理不等于固件状态回滚。Set 返回错误后，不要直接推断旧值还在；
Delete 返回错误后，也不要推断变量已消失。

## 5. 并发、保密与应用层职责

- 元信息查询和后续读取、写入或删除分别调用固件服务，查询结果只反映查询时的状态。
  其他写入者可在后续操作前改变变量；调用者负责协调对同一 Name/GUID 的访问。
  Read 的重试只处理缓冲区增长，不检测相同长度的内容替换。
- 属性匹配依据查询时的属性，不锁定变量，也不阻止后续修改。
- `NV | BS` 不保证只有本程序可读。sealed blob 不是明文秘密，但其 TPM/PCR 访问策略仍须正确。
- 版本、记录头、长度字段、哈希/签名、加密及 TPM blob 解码不在本库中。
- 是否因 Secure Boot 关闭而删除、失败后能否交出控制权，仍由 Unlocker 状态机决定。

## 6. 对照源码与验证

- [NVRAMCommand.cpp](./NVRAMCommand.cpp)：服务分发与 warning 处理。
- [UEFINvram.cpp](./UEFINvram.cpp)：元信息查询、分配、覆盖/删除保护。
- [EDK II UEFI Runtime Services 类型](../../../edk2/MdePkg/Include/Uefi/UefiSpec.h)。
- [UEFI 2.11 Runtime Services / Variable Services](https://uefi.org/specs/UEFI/2.11/08_Services_Runtime_Services.html)。
- [mock 测试](../../../tests/nvram-opal-migrate-test.cpp) 与
  [独立链接 fixture](../../../tests/uefi-nvram/Link.cpp)。

已验证范围是 mock/ASan/UBSan 和 DEBUG/RELEASE 编译链接；
不等于已验证真实主板掉电恢复、容量耗尽、写保护或 Secure Boot-off 删除时序。
