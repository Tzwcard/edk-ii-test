# 封存与启动解锁流程

## 接口

- `SealSecret-DoNotShipToUEFI/SealSecretFlow.cpp` 的 `RunSealSecret()`：
  检查单盘能力，生成材料，在 PCR15=B 封存并自检，替换应用变量并读回验证。
- `Unlocker/UnlockerFlow.cpp` 的 `RunUnlocker()`：检查应用变量和 Secure Boot，读取当前盘信息，解封材料并派生密码，
  使用显式选定的 SSC User1 或 ATA User 解锁。
- `BootSecurity/Entry.cpp`：装配固件服务并调用当前应用传入的唯一流程；仅在确认 PCR15=C 后允许返回。
- `BootSecurity/Configuration.cpp`：仅非秘密的平台配置，不包含算法或算法回调。

### 构建边界

| 模块 | 专属源码 | 算法接口 |
| --- | --- | --- |
| 工厂 SealSecret | `SealSecret.cpp`、`SealSecretFlow.cpp` | 工厂专属 `GenSecretUser` |
| 固件 Unlocker | `Unlocker.cpp`、`UnlockerFlow.cpp` | 解锁 KDF `DerivePassword` |

`SealSecret-DoNotShipToUEFI` 整个目录只属于工厂程序，不能进入量产固件。
Unlocker INF 不编译或包含该目录中的源文件和头文件，不引用工厂流程入口。
共用代码只提供平台配置、设备/记录检查和 PCR 阶段工具，不注册或调用 GenSecret。
工厂与固件的源文件边界不依赖编译优化、LTO 或链接器裁剪。

构造配置与获取协议本身不代表已到达规定 PCR 状态。流程先验证 PCR15=A，
执行 A→B，然后执行具体业务；成功、错误、无变量或设备已解锁分支均经过阶段关闭。
阶段操作通过 `TPMCommand::ExtendPcr()` 执行，不重试，不自动写事件日志。

## 配置及算法

默认 `Configured=FALSE`，两个 EFI 入口返回 `EFI_UNSUPPORTED`，不访问设备。
仅在以下项目全部确认后才可启用：

1. 配置 `ExpectedPcrA`、`EnterDigest`、`CloseDigest`。
   B/C 按 `SHA256(previous PCR || digest)` 计算，并在 Extend 后读回验证。
2. 显式设置 `DiskSecurity=TcgSsc` 或 `Ata`。SSC 内由 Discovery 选择支持的 Opal/Pyrite；
   不跨协议回退，不尝试 Admin1、Master 或其他认证身份。
3. 在 `SealSecret.cpp` 填入 `GenSecretUser()`。`K_factory` 及工厂材料生成逻辑仅属于工厂程序。
4. 在 `Unlocker.cpp` 填入 `DerivePassword()`，明确 salt、KDF 参数和输出编码。
   返回 1–32 字节 SSC PIN，ATA 必须返回完整 32 字节密码。

算法占位返回 `EFI_UNSUPPORTED`，不会产生可用密钥。`GenSecretUser` 输出 1–128 字节，
失败、Seal 后、自检后及解锁后都会清理相关秘密缓冲区。日志不打印秘密或密码。

## 设备与变量

要求恰好一个 NVMe PassThru 控制器和一个可枚举 namespace，Identify 的型号/序列号非空，
OACS 支持 Security Send/Receive，且明确选择的安全协议受到支持。

工厂仅检查安全能力，不改变硬盘密码、锁定状态或 MBR。
Unlocker 对已启用且已解锁的设备跳过认证；SSC 的 MBR 尚待完成时仍需要派生密码并设置 MBR Done。
SSC 解锁使用 Global Range 的精确读回验证，ATA 使用状态读回；不自动重发认证或解锁命令。
ATA Unlock（`0x0002`）成功并读回 `Locked=0` 后，显式执行 Freeze Lock（`0x0005`），
再确认 `Frozen=1`。Freeze 失败原样上报且不重试，PCR15 阶段关闭仍执行；
未执行 Unlock 的已解锁跳过分支不会额外发送 Freeze。

变量为 `ApplicationInfo-bd29e016-764e-4a58-9d53-d64fe953edab`，属性为 `NV | BS`。
Secure Boot 返回 0 时，仅删除该应用变量；查询失败不视为 Secure Boot 关闭。
关闭时的删除按专属 Name/GUID 执行，不因异常属性而跳过；删除后查询确认变量不存在。
删除或确认失败原样上报，不进行主控解封或解锁，且不允许交接。
其他普通错误不会自动删除变量。
工厂在 Seal/Unseal 自检成功后才删除旧记录，写入新记录并比较读回的全部字节和属性。
查询、删除和写入分别调用固件服务，调用方须协调对同一变量的并发访问。

### 记录格式

```text
offset  length  内容
0       8       magic = NVMEKEY1
8       4       version = 1，LE32
12      4       TPMBlob 记录长度，LE32
16      N       TPMBlob::Encode() 输出的 TPMSEAL1 v1
16+N    32      SHA256(header || TPMBlob)
```

不保存 Model/Serial，也不以原始盘身份拒绝替换盘；KDF 使用当前盘的 Serial。
记录要求精确总长、有效 SHA256、合法 TPMBlob 模板以及 PCR mask=BIT15。
SHA256 只检测数据损坏，不认证写入者；TPM 对象的可用性由 TPM 校验。
当前记录以二进制明文保存，不实现混淆或额外加密。

## PCR 阶段与返回值

`BOOT_SECURITY_RESULT` 分别报告业务状态、阶段关闭状态和 TPM_RC。
只有成功扩展关闭 digest 且读回得到预期 C，`HandoffAllowed` 才可能为 TRUE；
Secure Boot 关闭时还要求确认专属变量已删除。
业务失败但已到达 C 时，入口返回业务错误；阶段未知、Extend 超时、读回失败或状态不符时，
入口调用 `CpuDeadLoop()` 阻止继续返回。不会重试 Extend 或复位 PCR。
主板厂商仍须保证该入口在 BootManager 之前不可绕过地执行；本模块不自行挂接或调用 BootManager。

固件负责建立 A。目标系统不得有额外 PCR15 使用者；Linux LUKS2 对象另行绑定 PCR7+PCR15=C。
同一次启动不能再次运行封存/解锁入口以重建 B；完成一次流程后 PCR 已到 C，
下次运行须由固件按约定重新建立 A。工厂自检在单次封存流程的同一 B 内完成。
这两个应用不创建 LUKS 对象，不访问 Linux 分区，不修改 Secure Boot 配置。
暖重启、S3、PCR bank、实际主板变量和真实磁盘行为须由目标部署验证。

## 构建和验证

- 两个模块 INF 分别产生 `SealSecret.efi`、`Unlocker.efi`，仅模块内启用 freestanding C++17，
  无 STL、异常、RTTI 或 new/delete。
- `bash scripts/test-boot-security.sh`：ASan/UBSan 主机 mock，真实 SHA256、
  TPMBlob 编解码和 NVRAM 封装；TPM、NVMe 和固件服务为 mock。
  覆盖 512 次外层记录变异、秘密清理、阶段失败和入口禁止交接分支。
- `bash scripts/test-boot-security-edk.sh`：独立 DSC 的 X64 GCC DEBUG/RELEASE 编译链接，
  不执行生成的 EFI。
- `python3 scripts/test-boot-security-boundary.py`：按各自 INF 单独编译，
  检查头文件依赖和禁用优化/LTO/裁剪的部分链接目标符号，拒绝把工厂入口或生成算法带入 Unlocker。
- 未加入量产 DSC、签名、ISO 或自动启动路径；不应将未配置的 EFI 部署到生产固件。
