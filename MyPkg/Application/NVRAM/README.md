# UEFI NVRAM

本模块提供按 Name/GUID 读写和删除 UEFI 二进制变量的接口。

**文档导航：** 本文说明用法与约束；[DESIGN.md](./DESIGN.md) 说明调用链、服务参数、
各操作内部流程、状态码和失败后的处理边界。

## 分层

| 文件 | 职责 |
| --- | --- |
| `NVRAMCommand.h/.cpp` | 底层 `GetVariable` / 非空 `SetVariable` / 显式 `DeleteVariable`，转发到借用的 `EFI_RUNTIME_SERVICES` |
| `UEFINvram.h/.cpp` | 绑定 Name/GUID，提供有大小上限的分配式读取、覆盖保护、属性检查及定向删除 |


## 使用

示例中的 `Name`、`VendorGuid` 和记录内容由应用提供。

### 初始化与读取

```cpp
#include "UEFINvram.h"
extern "C" {
#include <Library/BaseMemoryLib.h> // 下方 WriteAndVerify 示例使用 CompareMem
#include <Library/MemoryAllocationLib.h>
}

UEFINvram Variable(Name, VendorGuid); // 默认 NV | BS，内部命令对象借用构造时的 gRT

UINT8 *Data = NULL;
UINTN Size = 0;
UINT32 Attributes = 0;
EFI_STATUS Status = Variable.Read(&Data, &Size, &Attributes);
if (Status == EFI_SUCCESS) {
    // 先检查实际 Attributes，再由上层验证并使用二进制 Data。
    // 如有保密要求，释放前由上层清零成功读出的缓冲区。
    FreePool(Data);
}
```

- 内部持有 `NVRAMCommand`；变量名字符串和借用的运行时服务表须在对象使用期间有效，GUID 按值保存。
  可通过第四个构造参数传入 `EFI_RUNTIME_SERVICES *`，省略或传 `NULL` 时使用构造时的 `gRT`。
- 读写和删除由接口调用显式发起，构造/析构只管理对象状态。
- 模块限定在 `ExitBootServices()` 前使用；即使属性包含 RT，也不承诺支持退出启动服务后的分配和调用。

### 创建、显式覆盖与读回验证

```cpp
// 创建：若已存在，返回 EFI_ALREADY_STARTED，不改旧值。
EFI_STATUS Status = Variable.Write(Record, RecordSize);

// 只有应用已经明确决定覆盖时才调用这一形式，不能因任意失败自动改走覆盖。
// Status = Variable.Write(Record, RecordSize, TRUE);
```

写入后读回比较：

```cpp
EFI_STATUS WriteAndVerify(
    const UEFINvram &Variable, const VOID *Record, UINTN RecordSize,
    UINT32 ExpectedAttributes, BOOLEAN AllowOverwrite
) {
    EFI_STATUS Status = Variable.Write(Record, RecordSize, AllowOverwrite);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    UINT8 *ReadBack = NULL;
    UINTN ReadBackSize = 0;
    UINT32 Attributes = 0;
    Status = Variable.Read(&ReadBack, &ReadBackSize, &Attributes);
    if (Status != EFI_SUCCESS) {
        return Status; // 写入成功，读回失败。
    }
    BOOLEAN Match = Attributes == ExpectedAttributes &&
        ReadBackSize == RecordSize &&
        CompareMem(ReadBack, Record, RecordSize) == 0;
    FreePool(ReadBack); // 如记录含秘密，由应用在 FreePool 前清零。
    return Match ? EFI_SUCCESS : EFI_COMPROMISED_DATA;
}
```

默认实例的 `ExpectedAttributes` 为 `EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS`。
此示例通过 `BaseMemoryLib` 的 `CompareMem()` 比较读回内容。

### 显式删除

```cpp
EFI_STATUS Status = Variable.Delete();
// EFI_SUCCESS：删除调用成功。
// EFI_NOT_FOUND：探测时就没有此变量，由应用决定是否视为可接受。
// 其他错误：不能假定变量已经删除，交接/报错策略由应用处理。
```

不要用 `Write(NULL, 0)` 删除：它返回 `EFI_INVALID_PARAMETER`。

## 底层 NVRAMCommand

- `GetVariable()` 使用 UEFI caller-buffer 约定：Size 输入容量，输出实际或所需长度。
  `Data=NULL, Size=0` 用于探测，正常保留 `EFI_BUFFER_TOO_SMALL`，不分配内存、不自动重试。
  Attributes 可省略；失败不等于变量不存在。
- `SetVariable()` 仅接受非空 Data、非零 Size；Attributes 原样传给固件验证。
  调用者须遵循 UEFI 属性语义，包括零访问属性可能触发删除的语义。
  属性由调用者明确传入，底层不提供覆盖、属性匹配、64 KiB 上限或记录完整性保护。
- `DeleteVariable()` 单独调用 `SetVariable(Name, Guid, 0, 0, NULL)`；
  底层删除没有属性匹配保护。应用正常使用带保护的 `UEFINvram::Delete()`。
- 底层检查参数和对应服务是否存在；服务未提供返回 `EFI_UNSUPPORTED`。
  非错误 warning 不当作成功，统一转为 `EFI_DEVICE_ERROR`。
- 所有变更只发送一次，不因失败或超时自动重发。返回失败不保证固件完全没有改变变量。

## 具体接口 UEFINvram

### Read

- `Read(&Data, &Size, &Attributes)` 成功后缓冲区归调用者所有，必须 `FreePool()`；
  失败时可写的输出清为 `Data=NULL, Size=0, Attributes=0`。
- 上限为 `UEFINvram::MaximumSize`（64 KiB），最多三轮“探测 → 分配 → 读取”，仅因
  `EFI_BUFFER_TOO_SMALL` 重试，持续增长返回 `EFI_ABORTED`。
- 拒绝零长度、超限和不一致的成功长度；读取途中变量消失时返回 `EFI_NOT_FOUND`。
  失败/重试路径先清零已分配的缓冲区再释放，不向调用者返回部分数据。
- Read 返回实际属性，不强制其与构造属性相同；便于上层检查异常记录。
  记录格式和内容由应用校验。

### Write

- `Write(Data, Size)` 默认只创建不存在的变量；已存在返回 `EFI_ALREADY_STARTED`。
- `Write(Data, Size, TRUE)` 显式允许覆盖，但现有属性必须与构造属性一致，否则
  `EFI_ACCESS_DENIED`。直接 Set 覆盖，不执行 delete-before-write。
- 只允许构造属性 `NV | BS` 或 `NV | BS | RT`，不支持 authenticated/append 写入。
  Data 必须非空，长度为 1–64 KiB；空写不会触发删除。
- 写入前查询存在性和属性；查询完成后，其他写入者仍可能修改该变量。
  不自动读回验证、回滚或重试；需要验证时由调用者显式 Read 并比较。

### Delete

- `Delete()` 只针对构造时的 Name/GUID，先检查现有属性是否匹配，再显式删除。
- 不存在原样返回 `EFI_NOT_FOUND`；属性不符返回 `EFI_ACCESS_DENIED`。
  已有变量为空或超过读取上限时仍可覆盖或删除，属性匹配要求不变。
  元信息查询失败时停止操作，不视为变量不存在。

## 构建与验证

- 四个源/头文件一起使用，依赖 `MdePkg`、`BaseMemoryLib`、`MemoryAllocationLib`、
  `UefiRuntimeServicesTableLib`。
- C++17 freestanding；INF 模块内设置 `-std=c++17 -ffreestanding -fno-exceptions -fno-rtti`，
  不修改 DSC 全局 C++ 标志，不引入 STL、异常、RTTI 或 new/delete。
- Ubuntu-24.04 WSL：
  - `bash scripts/test-nvram-opal-migrate.sh`：严格编译、ASan/UBSan mock，
    覆盖底层 caller-buffer 语义、显式删除、属性/覆盖保护、64 KiB 边界、增长竞态及失败路径；
    同时执行 NVMe/TCG mock 回归测试。
  - `bash scripts/test-uefi-nvram-edk.sh`：独立的 X64 GCC DEBUG/RELEASE 编译、
    链接及 EFI 生成；测试入口不执行 GetVariable/SetVariable，生成的 EFI 不会运行。
- 目标固件的持久化、容量和掉电恢复行为待验证。
