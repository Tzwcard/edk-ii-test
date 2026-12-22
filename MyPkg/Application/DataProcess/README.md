# UserPassword 派生

## 接口

`UserPassword.h/.cpp` 提供：

```cpp
EFI_STATUS Gen_UserPassword(
    CONST UINT8 *OgNvmeSecret,
    CONST NVME_IDENTITY *Identity,
    UINT8 UserPassword[32]);
```

- `OgNvmeSecret` 必须指向完整的 32 字节二进制数据；`NULL` 返回 `EFI_INVALID_PARAMETER`。
- `Identity` 使用唯一目标盘 nvme0 的 `ReadIdentity()` 输出。Model/Serial 已在读取时处理尾部填充，
  派生函数直接使用字段，不重复清洗。两个字段均须非空且以 NUL 结尾。
- 输出固定 32 字节；支持 secret 与输出重叠。失败时清零可写的输出。

```text
Password   = OgNvmeSecret 的原始 32 字节
Salt       = Serial || Model
Iterations = 1048576
PRF        = HMAC-SHA256
KeyLength  = 32
```

拼接无分隔符和末尾 NUL，输入输出均为原始二进制数据。
实现调用 `BaseCryptLib::Pkcs5HashPassword()`。

| 返回值 | 含义 |
| --- | --- |
| `EFI_SUCCESS` | 已生成完整密码 |
| `EFI_INVALID_PARAMETER` | 空指针、字段未终止或 Model/Serial 为空 |
| `EFI_DEVICE_ERROR` | BaseCryptLib 返回计算失败或未提供所需算法 |

## 构建与测试

需要 `UserPassword.cpp` 和 `NVMeCommand.h` 中的 `NVME_IDENTITY` 定义，包依赖 `MdePkg`、`CryptoPkg`，
库依赖 `BaseLib`、`BaseMemoryLib`、`BaseCryptLib`；使用模块内 freestanding C++17 选项。

`bash scripts/test-user-derivation.sh` 使用原始 EDK II 密码包装实现和系统 OpenSSL，
核对给定向量及 Python 参考实现，覆盖实际 Identity ABI、Identify 字段处理、二进制 secret、大小写、
参数错误和失败清零，并检查运行时目标文件的工厂代码边界。

`Unlocker.inf` 编译 `UserPassword.cpp`，由 `Unlocker.cpp` 的 `DerivePassword()` 调用，
输入为 TPM 解封的完整 32 字节 secret 和当前盘 Identity。SealSecret 不编译此派生实现。
工厂生成接口见 [UserSecret](../SealSecret-DoNotShipToUEFI/UserSecret.md)。
