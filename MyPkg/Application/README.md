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
    - `NVMe - ATA PassThru` 协议通讯（[NVMe/ATASecurity.c](./NVMe/ATASecurity.c)） - [AtaPassUtil](../ProofOfConcept/AtaPassUtil/README.md)
    - `TPM` 信息封入（[TPM/Seal.c](./TPM/Seal.c)） - [TPMOps](../ProofOfConcept/TPMOps/README.md)
    - `NVRAM` 数据读写（[NVRAM/ReadWrite.c](./NVRAM/ReadWrite.c)） - [UEFINVTest](../ProofOfConcept/UEFINVTest/README.md)
    - `Key Delivery Function` 密钥生成算法，需要跟初始化端同等（[KDF/Generate.c](./KDF/Generate.c)）


## Unlocker

- 从 `TPM` 解封密钥实现磁盘解锁
- 需要：
    - `NVMe` 信息获取（[NVMe/InfoFetch.cpp](./NVMe/InfoFetch.cpp)） - [NVMeDisp](../ProofOfConcept/NVMeDisp/README.md)
    - `NVMe - TCG OPAL` 协议通讯（[NVMe/TCGOpalSecurity.c](./NVMe/TCGOpalSecurity.c)） - [OpalTest](../ProofOfConcept/OpalTest/README.md)
    - `NVMe - ATA PassThru` 协议通讯（[NVMe/ATASecurity.c](./NVMe/ATASecurity.c)） - [AtaPassUtil](../ProofOfConcept/AtaPassUtil/README.md)
    - `TPM` 信息解封（[TPM/Unseal.c](./TPM/Unseal.c)） - [TPMOps](../ProofOfConcept/TPMOps/README.md)
    - `NVRAM` 数据读（[NVRAM/ReadWrite.c](./NVRAM/ReadWrite.c)） - [UEFINVTest](../ProofOfConcept/UEFINVTest/README.md)

## LBA

- 在支持 TCG 安全特性的前提下它支持`MBR Shadowing`的时候可以写入这份 LBA
- 原则上是给没有 NVMe TCG 解锁协议的盘作为 SED 解密用
- 基本上都是一个简单的字串输入程序，然后算出密码解锁硬盘并置`MBRDone=1`
- 本项目内可以用于显示错误信息等

## Process

> 所有步骤的简略描述

0. 硬盘准备
    1. 使用`KDFM(nvme_info, salt)`生成 nvme 管理密码作为`ATA: Master`/`TCG: SID/admin1`密码初始化
    2. 使用`FOO(info, salt)`生成对应 info 的 secret 作为用户密码生成材料，初始盘 info 为其自身信息
    3. 使用`KDF(secret, serial_num, ...)`生成 nvme 用户密码作为`ATA: User`/`TCG: user1`密码
    3. （TCG OPAL）设置`lock-range->global`
    4. （可选，需要TCG SSC支持）启用`MBR Shadowing`并烧入有错误提示的`LBA`
    5. （可选）目前镜像会封入初次启动解锁`luks`分区的随机密钥，然后初次启动脚本会再重新生成密钥替换初次的随机密钥，考虑把系统预先写入？
1. 首次出厂，使用`SealSecret`的 EFI 程序封入 secret
    > 运行于目标机器，因为需要把秘密封进其 TPM 内
    > 
    > 做成一个 U 盘让工厂执行？
    1. `FOO(nvme_info, salt)` 生成 `og_nvme_secret`
    2. 将 `og_nvme_secret` 使用 `PCR 0` 策略封入 TPM 获取解封材料
    3. TPM Seal 之后的数据使用 (NV | BS) flag 写入 UEFI NVRAM
    4. 每个读写步骤都验证
    5. 严格控制本 EFI 程序不出 public
2. 普通开机，使用`Unlocker`解锁
    > 运行于目标机器，计划跟厂商沟通做到 UEFI Boot 流程内
    1. 从 UEFI NVRAM 读取 TPM Unseal 凭据，使用 TPM 解封后获取 `og_nvme_secret`
    2. 使用`KDF(og_nvme_secret, drive_serial_num, ...)`生成 password 解锁硬盘（nvme使用opal/pyrite/ata sec进行访问控制）
    3. 假如是该盘的 first boot，收集机器信息期间生成`drive.info`发送到服务器作为生成本机`og_nvme_secret`的数据供日后发送替换盘
3. 硬盘坏了
    1. 通过数据库对应机器的`drive.info`生成`og_nvme_secret`然后走步骤`0.硬盘准备`初始化硬盘
    2. 使用镜像自动部署系统，但是部署完毕后马上断电不要进入初次启动脚本
    3. 断电后的盘直接寄出
    4. 取决于日后恢复流程：若镜像为当前同一套脚本则自动使用随机`luks2 key`解锁分区；若单独有恢复镜像则需要有屏幕提示手动输入初次解锁密钥。两种方案都会在首次开机后的脚本内更换成随机`luks key`然后封入`TPM`。

## 约定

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

