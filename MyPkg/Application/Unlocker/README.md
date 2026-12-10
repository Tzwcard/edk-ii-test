# 硬盘解锁

## 目的

- 从 `TPM` 读取通过 [SealSecret](../SealSecret-DoNotShipToUEFI/README.md) 生成的 `og_nvme_secret` 与硬盘序列号生成密钥，从而解锁硬盘。

## 执行逻辑

1. 检查 UEFI 变量 (NV | BS) 是否存在，不存在则退出
2. 检查 Secure Boot 状态，如果没有打开则删除上述 UEFI 变量 (NV | BS)
    - 本程序设计在`BootManager`之前，在这里防止用某种方法关闭`Secure Boot`后想通过某些办法获取这份 UEFI 变量
    - 需要验额外 PCR？不确定`Secure Boot`状态的`PCR 7`在`Unlocker`和`SealSecret`两个阶段是不是一致
3. 检查是否存在并只存在单个 NVMe 硬盘，不存在则退出
4. 检查 NVMe 安全设置，如果不支持 SSC 或不支持 ATA 透传 → ATA 安全特性则退出
    - 同时检查锁定状态，使能但是为解锁状态视为热重启，在这一步退出
5. 获取型号以及序列号（Model 和 Serial），获取失败则退出
6. 打开并读取 UEFI 变量，获取数据，失败则退出
    - 或者直接删除？因为能读取变量但是数据获取失败就可以认定为 corrupted
7. 检查 UEFI 变量内的内容是否于目标硬盘信息一致，不一致则退出
    - 更换过硬盘怎么办？这一步要去掉吗？
8. 通过 TPM2.0 使用 PCR 0 策略解封解密/解锁密钥材料 `og_nvme_secret`，失败则退出
9. 使用 `KDF(og_nvme_secret, curr_sn, salt)` 生成硬盘解锁密码进行对应解密/解锁操作，失败则退出
    - （TCG SSC）使用 `user1`、 Global range，操作完成后检查 `R&WLocked=0`，成功则置 `MBRDone=1`
    - （ATA SEC）使用 `User`，操作完成后检查 `Locked=0`
10. 完成

## Remarks
- `og_nvme_secret` 为设备唯一密钥生成秘密，实际密码需要通过算法例如 `PBKDF(og_nvme_secret, curr_sn, ...)` 计算出来，函数必须与加密/锁定时函数一致
- 当多种安全措施都可用时，优先度为 `OPAL SSC → Pyrite SSC → ATA Security`？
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
