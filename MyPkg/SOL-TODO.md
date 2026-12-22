# MyPkg 交接给 Sol 的修改清单

基线：`618d72a`。以下是待办，之前试改的代码和测试已撤回。

## 1. PCR15：解封授权交给 TPM

- A、B、C 是同一个 PCR15（SHA256 bank）的三个阶段。厂商建立 A，应用执行进入和关闭两次 Extend。两个 Extend 的输入 digest 是阶段标记，不是预期 PCR 值。
- `Application/BootSecurity/BootSecurity.h`、`Configuration.cpp`：移除 `ExpectedPcrA` 及相关配置要求，保留 `EnterDigest`、`CloseDigest`。不新增 A/B/C 预期值配置、日志或手工试值流程。
- `Application/BootSecurity/BootSecurity.cpp`、`Internal.h`：调整 `PhaseWindow`，去掉应用侧预计算 B/C 和读回比对 A/B/C 的授权判断。保留 TPM 命令结果检查、阶段跟踪和错误处理。不要删除 TPM 库通用的 PCR 读取接口。
- 工厂 Seal 绑定当时的 PCR15，保留同一阶段内的自检。正常启动由 TPM Unseal 策略判定是否允许解封，保留 `BIT15` 选择检查。工厂与正式启动的测量顺序须由平台保证；同次自检不能证明下次启动能复现该状态。
- 保留统一收尾：进入 Extend 成功后，业务失败、变量不存在、盘已解锁也要执行关闭 Extend。Extend 失败或结果不确定时禁止交接，不盲目重试。区分“关闭命令成功”和“已读回验证预期 C”，更新注释、日志及文档。
- `tests/boot-security-test.cpp`：将依赖固定 A 和读回次数的断言改为检查阶段顺序、调用次数、失败交接行为。用 mock 模拟封存与启动的 PCR 状态不匹配，返回策略拒绝，断言不调用 KDF 和磁盘认证，仍执行关闭。保留 Extend 超时测试。

## 2. ATA Freeze：仅加 TODO

在 `Application/Unlocker/UnlockerFlow.cpp` 的 `FreezeAtaSecurity()` 调用旁标记：待决定 Freeze 失败时是否应在关闭 PCR15 后阻止交接。本次保留现有错误返回、交接和已解锁跳过行为。

## 3. 修复 TPMBlob 单比特变异测试

`tests/boot-security-test.cpp` 当前字节索引和位索引都对同一计数器取余，160 字节样本的 512 轮只有 160 种独立变异。

- 每轮从原始 `ValidRecord` 重新复制，遍历 `i = 0 .. ValidRecord.size() * 8 - 1`，翻转字节 `i / 8` 的第 `i % 8` 位。
- 保留拒绝变异、未派生密码、未发起认证及阶段关闭断言。动态输出实际次数，当前样本应为 1280 次。
- 更新 `Application/BootSecurity/README.md` 的覆盖说明；同步 `Application/README.md` 和相关文档中的 PCR 阶段约定。

## 已确认的业务边界

- Seal 只在工厂初始化时执行一次。不改 NVRAM 替换流程，不新增硬盘已启用、已锁定或已完成初始化等前置条件。
- Secure Boot 明确关闭时，删除专属 NV 变量并确认不存在，关闭阶段后允许继续交接，不解封、不解锁。删除或确认失败仍禁止交接。查询失败不等同于关闭。
- 保持默认配置关闭。密钥算法、其他配置校验和量产集成不在本次范围内。

## 验收

在仓库根目录运行并记录结果：

```sh
bash scripts/test-boot-security.sh
python3 scripts/test-boot-security-boundary.py
bash scripts/test-boot-security-edk.sh
git diff --check
```

区分主机 mock、编译链接与真实硬件验证；未执行的检查注明原因。
