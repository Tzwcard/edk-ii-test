# 硬盘解锁

## 目的

- 从 `TPM` 读取通过 [SealSecret](../SealSecret-DoNotShipToUEFI/README.md) 生成的 `og_nvme_secret` 与硬盘序列号生成密钥，从而解锁硬盘。

## 执行逻辑

实现入口及 KDF 接入位置为 `Unlocker.cpp`，业务流程在 `UnlockerFlow.cpp`；
共用工具和配置见 [`BootSecurity`](../BootSecurity/README.md)。
本模块不编译、包含或引用工厂 SealSecret 目录中的代码。当前启用全零 A 的手动测试配置，
步骤及量产 TODO 见 [BootSecurity](../BootSecurity/README.md#配置及算法)。
`DerivePassword()` 已接入 `DataProcess/UserPassword.cpp`，要求 TPM 解封材料恰好为 32 字节。
PCR15 在变量/设备操作前从 A 推进到 B，所有业务返回路径均关闭到 C；
无法确认到达 C 时入口停止交接。下列步骤中的退出均遵守该规则。

1. 检查 UEFI 变量 (NV | BS) 是否存在，不存在则退出
2. 检查 Secure Boot 状态，如果没有打开则删除上述 UEFI 变量 (NV | BS)
    - 本程序设计在`BootManager`之前，在这里防止用某种方法关闭`Secure Boot`后想通过某些办法获取这份 UEFI 变量
    - 主控材料按下文 PCR15 阶段策略解封；Linux LUKS2 使用 PCR7 + PCR15，不要求主控材料也绑定 PCR7
3. 检查是否存在并只存在单个 NVMe 硬盘，不存在则退出
4. 检查 NVMe 安全设置，如果不支持 SSC 或不支持 ATA Device Server Password Security Protocol（0xEF）则退出
    - 同时检查锁定状态；使能但已解锁时可跳过主控解锁，但不能直接退出并跳过交接前的 PCR15 阶段关闭
5. 获取型号以及序列号（Model 和 Serial），获取失败则退出
6. 打开并读取 UEFI 变量，获取数据，失败则退出
    - 普通读取或记录校验失败不自动删除变量
7. 通过 TPMBlob 解码检查格式、长度、对象模板及 PCR15 选择，失败则退出
    - 记录不保存 Model/Serial；允许替换盘，KDF 使用当前盘的 Serial 和 Model
8. 使用流程开始时已建立的 SHA256 PCR15=B 状态，通过 TPM2.0 解封 `og_nvme_secret`
    - 失败路径不能直接带着仍可解封的 B 交接控制权，需按下文阶段约定处理
9. 使用 `Gen_UserPassword(og_nvme_secret, Identity, Password)` 派生原始 32 字节解锁密码，
   salt 为当前盘 `Serial || Model`，PBKDF2-HMAC-SHA256 迭代 1048576 次，失败则退出
    - （TCG SSC）使用 `user1`、Global Range，Set 和 EndSession 成功后，
      重新 Discovery 检查 `LockingEnabled=1`、`Locked=0`；
      MBR Shadowing 已启用且 Done 未完成时置 `MBRDone=1` 并读回验证
    - （ATA SEC）使用 `User` 执行 `0x0002 Unlock`，读回确认 `Locked=0` 后，
      发送 `0x0005 Freeze Lock` 并读回确认 `Frozen=1`；失败不重试，仍关闭 PCR15 阶段
10. 交接给 BootManager 前，向 PCR15 Extend 关闭 digest，得到 C；清理内存中的秘密材料
    - 不得因跳过磁盘解锁而跳过阶段关闭；失败时也不能假定 Extend 已完成

## PCR 阶段约定

- 完整约定见 [Application 总览：PCR15 阶段与 LUKS2 策略](../README.md#pcr15-阶段与-luks2-策略)。
- 主板厂商在本程序之前向 SHA256 PCR15 Extend 一次固定 digest，建立 A；
  本程序在主控 Unseal 前推进到 B，交接前推进到 C。工厂 SealSecret 使用相同配置预测 B，
  在 C 封存到该目标，不修改当前 PCR；实际 Unseal 在下次正常启动的 B 验证。
- 该机制依赖本程序先于 BootManager 且不能被绕过；固定 digest 不保密，也不是调用者身份证明。
- 所有交接路径都必须保证到达 C，包括无变量、磁盘检查失败或跳过主控解锁的分支；
  上述步骤中的“退出”不能理解为绕过阶段关闭直接返回 BootManager。
- Linux 的三个 LUKS2 分区共用 `PCR7 + PCR15=C` 策略，不在各分区解锁后 Extend；
  可并行解锁、独立重试。目标系统不启用其他 PCR15 使用者，包括额外的卷密钥测量。
- 当前方案保留 C，LUKS 材料在 PCR 状态不变期间仍可再次解封；主控材料的 B 窗口则已经关闭。
- 软件流程已有独立构建及 mock 验证；尚未完成目标固件和真实设备验证，未接入生产启动流程。

## Remarks
- `og_nvme_secret` 为原始 32 字节秘密；密码按上述固定 PBKDF2 参数派生，须与制盘端一致。
- 自动按 Opal > Pyrite > ATA Security 选择；高优先级协议存在时忽略低优先级协议，
  查询或认证失败不降级重试。也可通过配置显式指定 SSC 或 ATA。
- 使用`ATA Security`的时候需要跟主板厂商保证我们执行代码的时候它必须不是`FROZEN`状态
- 攻击者的想法
    1. 需要知道 UEFI 密码
    2. 需要能在 BootManager 期间运行自己的代码获取 NVRAM（BS 标识是`ExitBootServices()`前可用）
    3. 需要知道 NVRAM 数据是如何处理成平文可以直接使用
    4. 需要知道怎么使用平文数据配合 TPM 解封秘密
    5. 需要知道怎么使用秘密和硬盘的信息生成解锁用的用户密码
- 可能的攻击路线
    - 攻击者知道 UEFI/BIOS 密码之后运行自己的代码，获取 NVRAM 数据，并且使用对应方法获取 TPM 解封材料并且拿到 secret。随后可以在任意地方使用这个 secret 和对应的 nvme 信息算出 user1/user 的密钥
    0. UEFI / BIOS 密码可以通过例如从不知道哪里泄露的 UEFI 更新用固件文件，或者是从 SPI Flash Dump 出来的固件数据中获取
    1. 运行自己代码可能是关闭 Secure Boot 然后进入一个未签名的 EFI Shell
    2. UEFI NVRAM 数据列表可以在 EFI Shell 直接列出
    3. 数据处理成平文、怎么使用平文跟 TPM 通讯、解封的数据怎么使用来生成密码都需要攻击者获取本程序进行逆向，例如`0.`内举例的两种数据来源
- 可能遇到的问题
    - 检查不到 NVMe 时是否可以销毁 UEFI NVRAM？会不会有假阳性？
    - 怎么确定目标 NVMe 是我们的盘？
    - ~~如果以后要添加 SATA 盘的话怎么做？~~ 暂时不想这个
