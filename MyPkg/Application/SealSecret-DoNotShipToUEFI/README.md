# 秘密封装

## 目的

- 使用硬盘信息生成秘密封装到 `TPM` 内。
- 可以在启动时通过 [Unlocker](../Unlocker/README.md) 解封该秘密参与密钥生成，从而解锁硬盘。

## 执行逻辑

工厂兼容派生函数见 [UserSecret](./UserSecret.md)，已接入本程序的 `GenSecretUser()`。

实现入口为 `SealSecret.cpp`，业务流程在 `SealSecretFlow.cpp`；
共用工具和配置见 [`BootSecurity`](../BootSecurity/README.md)。
整个目录只用于工厂程序，不编译进 Unlocker 或量产固件。
当前启用全零 A 的手动测试配置，步骤及量产 TODO 见 [BootSecurity](../BootSecurity/README.md#配置及算法)。
`GenSecretUser()` 调用 `Gen_UserSecret()`，生成固定 32 字节秘密材料。
本程序通过 USB 在 BDS 后运行。（要求检查固件 Unlocker 已使 PCR15 到达配置的 C 吗？）
程序保持当前 PCR 不变，按预期 B 建立封存策略，返回前确认 PCR15 仍为 C。

1. 检查是否存在并只存在单个 NVMe 硬盘，不存在则退出
2. 检查 NVMe 安全设置，如果不支持 SSC 或不支持 ATA Device Server Password Security Protocol（0xEF）则退出
3. 获取型号以及序列号（Model 和 Serial），获取失败则退出
4. 使用`GenSecret_User(Model, Serial, secret)`生成用户密码材料 `og_nvme_secret` (Original NVMe Drive Secret)
    - 在 TCG OPAL/Pyrite SSC 下为 User1 密码材料
    - 在 ATA Security 下为 user 密码材料
    - 算法待定，但大概率是 SHA-256/SHA-256-HMAC
    - 该算法只存在于此 App 以及硬盘加密/锁定程序内
5. 计算预期 `B=SHA256(A || EnterDigest)`，再计算 `SHA256(B)` 作为 PCR 组合摘要，
    调用 `SealForPcrDigest()` 将 `og_nvme_secret` 绑定到预期 PCR15=B，失败则退出
    - 无论是否失败，封入操作后马上清理内存内的密码
    - 当前 PCR15=C，不执行 Unseal 自检；下次正常启动在真实 B 解封验证
6. 检查 UEFI 变量 (NV | BS) 是否存在，存在则移除，移除失败则退出
    - 此 App 只作用在工厂初始化阶段，所以该变量不需要管它是否为旧数据
    - 读写删除可参照 UEFINVTest
7. 将数据写入到上述 UEFI 变量内，失败则退出
    - 数据直接使用 TPMBlob 编码，不保存 Model/Serial
    - 换盘时 KDF 使用当前硬盘的 Serial 和 Model，原始盘信息由工厂数据库保存
    - TPM 校验对象完整性及 public/private 绑定，不提供记录写入者身份认证
    - 写入后验证数据一致性
8. 清理秘密材料，读回确认 PCR15 仍为 C 后返回

## PCR 阶段约定

- 完整约定见 [Application 总览：PCR15 阶段与 LUKS2 策略](../README.md#pcr15-阶段与-luks2-策略)。
- 主板厂商建立 A；量产 Unlocker 执行 A→B→C，再由 BootManager 启动 USB 工厂工具。
- SealSecret 使用相同 A 和应用阶段 digest 计算预期 B，通过 TRIAL PolicyPCR 建立策略。
  它不复位或扩展 PCR15，当前处于 C 时仍可创建绑定 B 的对象。
- 主控材料当前绑定 PCR15=B；Linux 三个 LUKS2 分区的对象另行绑定 PCR7 + PCR15=C，
  不把这两种策略混为一谈。LUKS provisioning 要使用 Linux 实际解锁阶段的 PCR7 状态。
- 入口和返回前均检查实际 PCR15=C；检查失败时阻止交接。
- 软件流程已有独立构建及 mock 验证；尚未完成目标固件和真实设备验证，未接入生产启动流程。

## Remarks
- 上述只作为封存解密密钥到 TPM 内，密钥材料生成函数`GenSecret_User()`必须与加密/锁定时函数一致
- 不会验证材料是否能正常解锁硬盘，只负责把算出来的数据封入 TPM 再写入 UEFI NV
- 这里不会变更硬盘加密/锁定状态，它可以是已启用安全特性，也可以是未启用安全特性；但必须支持至少一种，例如`TCG SSC`或者`ATA Security`
- 一般来说到了这一步需要插入的硬盘已经是启用安全特性了的
- 本程序只允许存在于工厂制造阶段，不能使用也不能出现在这之外

