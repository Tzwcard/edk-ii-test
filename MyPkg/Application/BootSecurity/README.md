# 封存与启动解锁流程

## 接口

- `SealSecret-DoNotShipToUEFI/SealSecretFlow.cpp` 的 `RunSealSecret()`：
  在现有 PCR15=C 上检查单盘能力并生成材料，封存到预期 B，替换应用变量并读回验证。
- `Unlocker/UnlockerFlow.cpp` 的 `RunUnlocker()`：检查应用变量和 Secure Boot，读取当前盘信息，解封材料并派生密码，
  按 Opal > Pyrite > ATA Security 选择协议，使用 SSC User1 或 ATA User 解锁。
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

Unlocker 先验证 PCR15=A，执行 A→B，再解封和解锁；所有业务分支均经过阶段关闭。
阶段操作通过 `TPMCommand::ExtendPcr()` 执行，不重试，不自动写事件日志。
USB SealSecret 验证现有 PCR15=C，通过 trial policy 封存到预期 B；不执行 Extend 或 Reset。

## 配置及算法

当前 `Configuration.cpp` 为已启用的手动测试配置（`Configured=TRUE`）：

- `ExpectedPcrA`：32 字节全零。
- `EnterDigest`：`SHA256("PunchOS-PCR15-Test-Enter-v1")`。
- `CloseDigest`：`SHA256("PunchOS-PCR15-Test-Close-v1")`。
- `DiskSecurity=Auto`：先查询协议列表，SSC 内按 Opal2 > Opal1 > Pyrite2 > Pyrite1 选择；
  未宣告 SSC 时才选择 ATA。选定协议查询、认证或解锁失败均直接返回，不降级重试。

B/C 按 `SHA256(previous PCR || digest)` 计算，并在 Extend 后读回验证。
源码 TODO 标明量产前须替换 A、确认正式阶段标签并完成 BootManager 前不可绕过的集成。
`Configured=FALSE` 仍可关闭两个入口，关闭时返回 `EFI_UNSUPPORTED` 且不访问设备。

构建两个目标：`bash scripts/test-boot-security-edk.sh`。这是增量构建，源码不变时
EFI 时间戳可以保持不变；脚本输出完整路径、修改时间、SHA256 和内容是否变化。
强制重建两个应用可加 `--rebuild`，仅清理应用生成文件，保留库缓存。
只构建 DEBUG 可用 `bash scripts/test-boot-security-edk.sh --target DEBUG`。
此脚本不签名、不更新 `out/DEBUG`、`out/RELEASE` 或 ISO；产物位于
`Build/BootSecurityLink/{DEBUG,RELEASE}_GCC/X64/`。
DEBUG 使用 `UefiDebugLibConOut` 将 `LOG_*` 输出到 UEFI 控制台，开启全部日志级别；
RELEASE 使用空日志库，`LOG_*` 宏不求值参数。

测试前确认专属变量不存在且 SHA256 PCR15 全零：先运行 Unlocker，预计返回 `EFI_NOT_FOUND`，
但阶段仍推进至 C；同一次启动运行 SealSecret，在 C 封存到预期 B。
重新启动后读回确认 PCR15 恢复全零，再运行 Unlocker 验证解封和解锁。
SealSecret 会替换专属变量，但不设置硬盘密码；测试盘必须已按相同算法设置密码。
Unlocker 要求 Secure Boot 开启，关闭时会删除专属变量；已解锁且无需 MBR Done 的盘会跳过解封。

`SealSecret.cpp` 的 `GenSecretUser()` 已接入工厂 `Gen_UserSecret()`，输出固定 32 字节。
`Unlocker.cpp` 的 `DerivePassword()` 已接入 `Gen_UserPassword()`，要求解封材料恰好为 32 字节，
使用当前盘 `Serial || Model` 作为 salt，执行 1048576 次 PBKDF2-HMAC-SHA256，
为 SSC User1 和 ATA User 输出相同规则的原始 32 字节密码。
失败、Seal 后及解锁后都会清理相关秘密缓冲区。日志不打印秘密或密码。

## 设备与变量

要求恰好一个 NVMe PassThru 控制器和一个可枚举 namespace，Identify 的型号/序列号非空，
OACS 支持 Security Send/Receive，且自动选择或显式指定的安全协议受到支持。

工厂仅检查安全能力，不改变硬盘密码、锁定状态或 MBR。
Unlocker 对已启用且已解锁的设备跳过认证；SSC 的 MBR 尚待完成时仍需要派生密码并设置 MBR Done。
SSC 解锁在 User1 Set/EndSession 成功后，通过 Discovery 验证 LockingEnabled=1、Locked=0；
ATA 使用状态读回。查询或验证失败均报错，不自动重发认证或解锁命令。
ATA Unlock（`0x0002`）成功并读回 `Locked=0` 后，显式执行 Freeze Lock（`0x0005`），
再确认 `Frozen=1`。Freeze 失败原样上报且不重试，PCR15 阶段关闭仍执行；
未执行 Unlock 的已解锁跳过分支不会额外发送 Freeze。

变量为 `ApplicationInfo-bd29e016-764e-4a58-9d53-d64fe953edab`，属性为 `NV | BS`。
Secure Boot 返回 0 时，仅删除该应用变量；查询失败不视为 Secure Boot 关闭。
关闭时的删除按专属 Name/GUID 执行，不因异常属性而跳过；删除后查询确认变量不存在。
删除或确认失败原样上报，不进行主控解封或解锁，且不允许交接。
其他普通错误不会自动删除变量。
工厂在按预期 B 封存成功后才删除旧记录，写入新记录并比较读回的全部字节和属性。
Unseal 验证由下次启动的 Unlocker 在 B 执行。
查询、删除和写入分别调用固件服务，调用方须协调对同一变量的并发访问。

### 记录格式

变量内容直接使用 `TPMBlob::Encode()` 的完整输出，通过 `TPMBlob::Decode()` 读取。
字段布局见 [TPMBlob 记录格式](../TPM/DESIGN.md#7-v1-记录格式tpmseal1)。

不保存 Model/Serial，也不以原始盘身份拒绝替换盘；KDF 使用当前盘的 Serial 和 Model。
记录要求精确总长、合法 TPMBlob 模板以及 PCR mask=BIT15。
TPM 校验 private 对象的完整性及其与 public、父对象的绑定；调用者显式检查 PCR 选择。
这些检查不提供记录来源认证。
当前记录以二进制明文保存，不实现混淆或额外加密。

## PCR 阶段与返回值

`BOOT_SECURITY_RESULT` 分别报告业务状态、阶段关闭状态和 TPM_RC。
Unlocker 成功扩展关闭 digest 且读回得到预期 C，`HandoffAllowed` 才可能为 TRUE；
Secure Boot 关闭时还要求确认专属变量已删除。
SealSecret 只读确认入口与返回前 PCR15 均为 C，不重新推进阶段。
业务失败但已到达 C 时，入口返回业务错误；阶段未知、Extend 超时、读回失败或状态不符时，
入口调用 `CpuDeadLoop()` 阻止继续返回。不会重试 Extend 或复位 PCR。
主板厂商仍须保证该入口在 BootManager 之前不可绕过地执行；本模块不自行挂接或调用 BootManager。

固件负责建立 A。目标系统不得有额外 PCR15 使用者；Linux LUKS2 对象另行绑定 PCR7+PCR15=C。
同一次启动中 Unlocker 不可重复执行 A→B；下次正常启动由固件重新建立 A。
USB 工厂工具可在 C 运行；预期 B 的 Unseal 验证须在下一次正常启动执行。
这两个应用不创建 LUKS 对象，不访问 Linux 分区，不修改 Secure Boot 配置。
暖重启、S3、PCR bank、实际主板变量和真实磁盘行为须由目标部署验证。

## 构建和验证

- 两个模块 INF 分别产生 `SealSecret.efi`、`Unlocker.efi`，仅模块内启用 freestanding C++17，
  无 STL、异常、RTTI 或 new/delete。
- `bash scripts/test-boot-security.sh`：ASan/UBSan 主机 mock，真实 SHA256、
  TPMBlob 编解码和 NVRAM 封装；TPM、NVMe 和固件服务为 mock。
  覆盖 512 次 TPMBlob 记录变异、秘密清理、阶段失败和入口禁止交接分支；
  格式有效的对象篡改交由 TPM 检查，测试中由 TPM mock 模拟拒绝。
- `bash scripts/test-boot-security-edk.sh`：独立 DSC 的 X64 GCC DEBUG/RELEASE 编译链接，
  不执行生成的 EFI。
- `python3 scripts/test-boot-security-boundary.py`：按各自 INF 单独编译，
  检查头文件依赖和禁用优化/LTO/裁剪的部分链接目标符号，拒绝把工厂入口或生成算法带入 Unlocker。
- 未加入量产 DSC、签名、ISO 或自动启动路径；不应将未配置的 EFI 部署到生产固件。
