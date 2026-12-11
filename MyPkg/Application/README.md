# 程序代码

## C++ 编译

- Application 实现文件使用 `.cpp`，由 GCC 的 C++ 前端按 C++17 编译。
- C++ 选项限定在 `Test/TestMain.inf` 的 `[BuildOptions]`，不放在 DSC 全局；
  后续 Application 模块按需在自己的 INF 中设置，PoC 和依赖库不继承这些选项。
- EDK II 的 C 库头文件使用 `extern "C"`，UEFI 入口保留 C linkage 和 `EFIAPI`。
- 仅迁移编译语言，不重写业务逻辑、不引入 STL/异常/RTTI 或 `new/delete` 运行时。
- 现有统一构建、签名、ISO 入口不变；SealSecret/Unlocker 草稿仍不参与正式构建。

## 独立的 ProofOfConcept

- 调研、验证代码现放在同级的 [../ProofOfConcept](../ProofOfConcept/README.md)，不混入 Application 目录。
- 构建入口不拆分：仍统一编译、签名并打包到同一个 ISO。

## SealSecret-DoNotShipToUEFI

- 解锁密钥封入 `TPM` 的程序
- 需要：
    - `NVMe` 信息获取（[NVMe/InfoFetch.cpp](./NVMe/InfoFetch.cpp)） - [NVMeDisp](../ProofOfConcept/NVMeDisp/README.md)
    - `NVMe - TCG OPAL` 协议通讯（[NVMe/TCGOpalSecurity.c](./NVMe/TCGOpalSecurity.c)） - [OpalTest](../ProofOfConcept/OpalTest/README.md)
    - `ATA Device Server Password Security Protocol（0xEF）`，通过 NVMe Security Send/Receive 通讯（[NVMe/NVMeSecurity.h](./NVMe/NVMeSecurity.h)） - [AtaPassUtil](../ProofOfConcept/AtaPassUtil/README.md)
    - `TPM` 信息封入（[TPM/Seal.c](./TPM/Seal.c)） - [TPMOps](../ProofOfConcept/TPMOps/README.md)
    - `NVRAM` 数据读写（[NVRAM/ReadWrite.c](./NVRAM/ReadWrite.c)） - [UEFINVTest](../ProofOfConcept/UEFINVTest/README.md)
    - `Key Delivery Function` 密钥生成算法，需要跟初始化端同等（[KDF/Generate.c](./KDF/Generate.c)）


## Unlocker

- 从 `TPM` 解封密钥实现磁盘解锁
- 需要：
    - `NVMe` 信息获取（[NVMe/InfoFetch.cpp](./NVMe/InfoFetch.cpp)） - [NVMeDisp](../ProofOfConcept/NVMeDisp/README.md)
    - `NVMe - TCG OPAL` 协议通讯（[NVMe/TCGOpalSecurity.c](./NVMe/TCGOpalSecurity.c)） - [OpalTest](../ProofOfConcept/OpalTest/README.md)
    - `ATA Device Server Password Security Protocol（0xEF）`，通过 NVMe Security Send/Receive 通讯（[NVMe/NVMeSecurity.h](./NVMe/NVMeSecurity.h)） - [AtaPassUtil](../ProofOfConcept/AtaPassUtil/README.md)
    - `TPM` 信息解封（[TPM/Unseal.c](./TPM/Unseal.c)） - [TPMOps](../ProofOfConcept/TPMOps/README.md)
    - `NVRAM` 数据读（[NVRAM/ReadWrite.c](./NVRAM/ReadWrite.c)） - [UEFINVTest](../ProofOfConcept/UEFINVTest/README.md)

## Process

> 所有步骤的简略描述

0. 硬盘准备，使用`NVMeSecurityInit`（待定）
    1. 使用`KDFM(nvme_info, salt)`生成 nvme 管理密码作为`ATA: Master`/`TCG: SID/admin1`密码初始化
    2. 使用`FOO(info, salt)`生成对应 info 的 secret 作为用户密码生成材料，初始盘 info 为其自身信息
    3. 使用`KDF(secret, serial_num, ...)`生成 nvme 用户密码作为`ATA: User`/`TCG: user1`密码
    3. （TCG OPAL）设置`lock-range->global`
    4. （可选）目前镜像会封入初次启动解锁`luks`分区的随机密钥，然后初次启动脚本会再重新生成密钥替换初次的随机密钥。所以我们可以先把系统在这一步写入，不用再在实际机器上安装？
    5. （可选）在支持`MBRShadowing`的情况下设置`MBREnable=1`并上传空白`PBA/LBA0`，但是记得解锁时设置`MBRDone=1`，使其在未解密状态下不会有`I/O ERROR`而是直接显示为未格式化硬盘
1. 首次出厂，使用`SealSecret`的 EFI 程序封入 secret
    > 运行于目标机器，因为需要把秘密封进其 TPM 内
    > 
    > 做成一个 U 盘让工厂执行？
    1. `FOO(nvme_info, salt)` 生成 `og_nvme_secret`
    2. 将 `og_nvme_secret` 使用 SHA256 bank 的 `PCR15=B` 策略封入 TPM 获取解封材料，阶段约定见下文
    3. TPM Seal 之后的数据使用 (NV | BS) flag 写入 UEFI NVRAM
    4. 每个读写步骤都验证
    5. 严格控制本 EFI 程序不出 public
2. 普通开机，使用`Unlocker`解锁
    > 运行于目标机器，计划跟厂商沟通做到 UEFI Boot 流程内
    1. 从 UEFI NVRAM 读取 TPM Unseal 凭据，使用 TPM 解封后获取 `og_nvme_secret`
    2. 使用`KDF(og_nvme_secret, drive_serial_num, ...)`生成 password 解锁硬盘（nvme使用opal/pyrite/ata sec进行访问控制）
        - 在交接给 BootManager 前，将 PCR15 从 B 推进到 C，关闭本次启动的主控解锁材料解封窗口
    3. 假如是该盘的 first boot，收集机器信息期间生成`drive.info`发送到服务器作为生成本机`og_nvme_secret`的数据供日后发送替换盘
3. 硬盘坏了，要 RMA
    1. 使用镜像自动部署系统，但是部署完毕后马上断电不要进入初次启动脚本（或者额外准备一份部署完 shutdown rather than reboot 的部署镜像）
    2. 通过数据库对应机器的`drive.info`生成`og_nvme_secret`然后走步骤`0.硬盘准备`初始化硬盘相关密码并配置加密/锁定
    - 上述两步可以顺序调换
    3. 断电后的盘直接寄出
    4. 取决于日后恢复流程：若镜像为当前同一套脚本则自动使用随机`luks2 key`解锁分区；若单独有恢复镜像则需要有屏幕提示手动输入初次解锁密钥。两种方案都会在首次开机后的脚本内更换成随机`luks key`然后封入`TPM`。

## 约定

### PCR15 阶段与 LUKS2 策略（讨论草稿）

- 当前设计使用 SHA256 bank 的 PCR15 管理解封阶段，替代前述旧方案中的 PCR0。
- 部署前提：Unlocker 必定先于 BootManager 执行且不能被绕过；目标系统的其他组件不使用 PCR15。
  已观察到目标系统启动后的 PCR15 为全零，但这不是所有 OS 或未来配置都保证空闲的承诺。
- 主板厂商在 TPM 初始化完成后、SealSecret/Unlocker 执行前，向 PCR15 Extend 一次约定的固定 digest，得到状态 A。
  双方固定 digest 的字节内容、长度、执行时点及次数；正常启动只执行一次，并记录 TPM 事件日志。
- SealSecret 与 Unlocker 在 TPM Seal/Unseal 前，向 PCR15 Extend 相同的阶段 digest，得到状态 B。
- 工厂把主控解锁材料 `og_nvme_secret` 绑定到 `PCR15=B`；Unlocker 在 B 解封并使用后，
  在交接前再 Extend 约定的关闭 digest，得到状态 C。
  关闭 digest 使用固定阶段标记即可，不要求测量程序自身。
- Linux 的三个 LUKS2 分区均绑定同一组状态：`PCR7 + PCR15=C`。
  PCR7 约束 Secure Boot 测量状态；PCR15 约束固件已关闭主控解封窗口这一阶段。
  三个分区可以使用独立密钥、独立 sealed object，但共用相同 PCR 策略。

```text
PCR15 初始化
  → 厂商固定 digest → A
  → 应用阶段 digest → B：工厂 Seal / Unlocker Unseal 主控解锁材料
  → 关闭 digest     → C：BootManager → Linux，三个 LUKS2 分区共用 PCR7 + PCR15=C
```

- Extend 不是任意赋值：`PCR_new = SHA256(PCR_old || digest)`。
  固定 digest 是公开阶段标记，不是密码，也不单独证明固件完整性或调用者身份。
- 工厂 Seal 与正式 Unseal 必须经过相同测量顺序并到达相同的 B；Seal 后自检 Unseal 应在 B 完成，
  不能再次 Extend 应用阶段 digest。工厂与正式启动是各自启动中的同一阶段，不是在一次启动内重复推进。
- 普通 `PolicyPCR` 检查、TPM Unseal 和 LUKS2 解锁本身不修改 PCR。
  本设计不把各分区解锁纳入 Extend，不采用逐分区的 C→D→E→F，允许并行解锁和独立重试。
  不启用 `tpm2-measure-pcr=` 等向 PCR15 测量卷密钥的额外功能，也不允许其他组件插入 PCR15 测量。
- 当前方案保留 C，不要求 LUKS2 解锁后再 Extend。因此 PCR7 和 PCR15 状态不变时，
  三个 LUKS 对象仍可再次解封；这不影响已通过 B→C 关闭的主控解封窗口。
- LUKS2 provisioning 应绑定实际 Linux 解锁时的 PCR7 状态，不能直接假定固件早期的 PCR7 与其一致。
- 即使因硬盘已解锁而跳过主控 Unseal，也不能跳过交接前的阶段关闭；所有交接路径都要保证到达 C。
  Extend 失败时不能假定窗口已关闭；恢复或救援路径也不能直接带着 B 交出控制权。
- 正常 `Startup(CLEAR)` 下 PCR15 从全零开始；warm reboot 和 S3 恢复路径须与厂商分别确认，
  不能对所有恢复路径都假定初始值为零。
- 以上为设计约定，尚未实现或完成目标硬件验证；现有 PCR-only TPM 迁移模块只支持单个 SHA256 PCR，
  不应将这里的 `PCR7 + PCR15` 多 PCR 策略视为已经实现。

### NVRAM 数据结构
```
  {
    MAGIC
    VERSION

    // 可能不存下面两个？
    MODEL[]
    SERIAL[]

    // PCR VALUES，存0和7？
    PCR[]

    SIZE_PRI
    SIZE_PUB
    SIZE_X
    SIZE_Y
    ...

    TPM_DATA (PRI+PUB+X+Y+...?)

    SHA256 (ABOVE ALL)
  }
```
- 信息需要进行混淆/加密使其他人就算能读取到也不能直接用
    - 因为设计上保存使用`(NV | BS)`，因为设计是一个`UEFI Shell`运行的程序。但是`BS`的话其他`BootManager`拉起的`EFI`也能读到，所以加入简单混淆变成高熵数据
    - 可以用比较轻量的例如简单的流式加解密算法
    - 又或者使用 UEFI/TCG 提供的封装好的 cryptography 算法

### NVRAM PATH
- `ApplicationInfo-bd29e016-764e-4a58-9d53-d64fe953edab`

## Remarks
- `drive.info`数据库需要做到尽量与外界隔离，最好是离线？

