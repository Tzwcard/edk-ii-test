/** @file
  提供 Opal/Pyrite User1 的 Global Range 查询、解锁及 MBRControl.Done 设置。
  本文件与 TCGSecurity.cpp 配套使用，不依赖 PoC 或其他 Application 模块。
  INF 包依赖：MdePkg、SecurityPkg。库依赖：BaseLib、BaseMemoryLib、
  MemoryAllocationLib, DebugLib, UefiBootServicesTableLib, TcgStorageOpalLib,
   TcgStorageCoreLib（Opal 库还需要平台提供 TimerLib 映射）。
  模块内 CXX_FLAGS：-std=c++17 -ffreestanding -fno-exceptions -fno-rtti。
  不枚举硬盘、不派生或修改 PIN、不修改 ACE、不激活、不上锁、
  不擦除、不执行 Revert、不上传 PBA，也不自动回退到 Admin1。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef TCG_SECURITY_H_
#define TCG_SECURITY_H_

extern "C" {
#include <Uefi.h>
#include <Library/TcgStorageOpalLib.h>
}

struct TCG_SECURITY_RESULT {
    TCG_RESULT Result;
    UINT8 MethodStatus;
    TCG_RESULT EndResult;
    EFI_STATUS TransportStatus;
};

struct TCG_SECURITY_GLOBAL_RANGE {
    BOOLEAN ReadLockEnabled;
    BOOLEAN WriteLockEnabled;
    BOOLEAN ReadLocked;
    BOOLEAN WriteLocked;
};

class TCGSecurity {
public:
    // 借用目标设备的 SSCP 传输接口，调用者负责保证其生命周期。
    // 固件 SSCP 的 MediaId/IoAlign 取自对应 BlockIo；NVMeCommand 适配接口
    // 使用 MediaId=0 和控制器 IoAlign。BaseComId 取自 Discovery。
    // 构造和析构函数均不执行硬盘 I/O；仅在 ExitBootServices 前使用。
    TCGSecurity(
        IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *Sscp, IN UINT32 MediaId,
        IN UINT16 BaseComId, IN UINTN IoAlign = 1
    );
    ~TCGSecurity();
    TCGSecurity(const TCGSecurity&) = delete;
    TCGSecurity& operator=(const TCGSecurity&) = delete;

    // PIN 为 1..32 字节原始数据，支持二进制及内嵌 NUL，不重试密码。
    // 仅清除 Global Range 的 ReadLocked/WriteLocked，不修改使能或几何参数。
    EFI_STATUS UnlockUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize);
    // 通过认证执行 Get，仅尝试登录一次。
    // 要求硬盘已授予 User1 Get ACE；仅在 EFI_SUCCESS 时输出有效。
    EFI_STATUS ReadGlobalRangeUser1(
        IN CONST UINT8 *Pin, IN UINT32 PinSize, OUT TCG_SECURITY_GLOBAL_RANGE *Range
    );
    // 在同一个 User1 会话内执行 Set，仅读回 7/8 列验证两项 Locked=FALSE。
    // 不要求读取使能列；不回滚或重试 Set。
    EFI_STATUS UnlockAndVerifyUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize);
    // 仅设置 MBRControl.Done=TRUE，不解锁、不修改 Enable 或复位策略。
    // 硬盘必须已授予 User1 对该列的 ACE；拒绝后直接返回失败。
    EFI_STATUS MbrDoneUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize);
    // 分别保存方法和会话结束的诊断结果，EndSession 成功不覆盖方法失败。
    CONST TCG_SECURITY_RESULT &GetLastResult() const;

private:
    struct ALIGNED_SSCP {
        EFI_STORAGE_SECURITY_COMMAND_PROTOCOL Protocol; // 首成员，供回调还原所属对象
        TCGSecurity *Owner;
    };
    EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *_backend;
    UINT32 _media_id;
    UINT16 _base_com_id;
    UINTN _io_align;
    ALIGNED_SSCP _aligned;
    OPAL_SESSION _session;
    TCG_SECURITY_RESULT _result;

    static EFI_STATUS EFIAPI _AlignedSend(
        IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *This, IN UINT32 MediaId, IN UINT64 Timeout,
        IN UINT8 Protocol, IN UINT16 Specific, IN UINTN Size, IN VOID *Data
    );
    static EFI_STATUS EFIAPI _AlignedReceive(
        IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *This, IN UINT32 MediaId, IN UINT64 Timeout,
        IN UINT8 Protocol, IN UINT16 Specific, IN UINTN Size, OUT VOID *Data, OUT UINTN *Transferred
    );
    EFI_STATUS _StartUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize);
    EFI_STATUS _EndSession(IN EFI_STATUS Status);
    EFI_STATUS _MethodResult(IN TCG_RESULT Result, IN UINT8 MethodStatus);
    TCG_RESULT _Exchange(
        IN OUT UINT8 Buffer[512], IN UINT32 SendSize, OUT TCG_PARSE_STRUCT *Response = NULL
    );
    TCG_RESULT _GetGlobalRange(
        OUT TCG_SECURITY_GLOBAL_RANGE *Range, IN BOOLEAN IncludeEnable = TRUE);
    TCG_RESULT _SetMbrDone(VOID);
};

#endif
