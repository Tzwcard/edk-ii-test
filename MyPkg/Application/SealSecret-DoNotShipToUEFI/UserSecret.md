# 工厂 UserSecret 生成

`UserSecret.h/.cpp` 提供 `Gen_UserSecret(Identity, OgNvmeSecret)`，输出固定 32 字节。

```text
Key     = MD5("PeroperoGames")                    // 原始 16 字节
Message = Model || Serial || "PunchOSOGNVMESECRET"
Output  = HMAC-SHA256(Key, Message)               // 原始 32 字节
```

`Identity` 使用唯一目标盘 nvme0 的 `ReadIdentity()` 输出，Model/Serial 已处理尾部填充。
函数直接使用字段，保留大小写、前导和内部空格，不重复清洗。
拼接无分隔符，不包含字符串末尾的 NUL。两个字段均须非空且以 NUL 结尾。

固定标签的 MD5 结果预计算为原始 16 字节 `5747349b78ccd6a761d346e49b2c838d`，
仅存放在工厂源码中。HMAC 使用 BaseCryptLib 的 `HmacSha256All()`，无需启用 MD5 编译开关。

- 成功返回 `EFI_SUCCESS`。
- 参数错误返回 `EFI_INVALID_PARAMETER`。
- 密码库计算失败返回 `EFI_DEVICE_ERROR`。
- 失败时清零可写的 32 字节输出；临时消息和派生缓冲区使用后清零。

## 兼容向量

```text
Model  = Model
Serial = 123456
Secret = 4138d05c3a1dcef528938c145a69a7f47fb079162c93ae5457d60c914e967a79
```

上述 secret 传入 `Gen_UserPassword()` 后：

```text
Password = 72fad7aa4205b36a0af7ca451a8c99c7b558e07cebea030d1890dc5a01d3bf6d
```

测试：`bash scripts/test-user-derivation.sh`。
`SealSecret.inf` 编译本实现，由 `SealSecret.cpp` 的 `GenSecretUser()` 调用。
UserPassword 为必须提供 secret 的运行时接口，
见 [DataProcess](../DataProcess/README.md)。
