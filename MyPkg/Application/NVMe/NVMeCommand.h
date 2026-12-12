/** @file
  控制器级 NVMe Identify 和 Security Send/Receive 传输接口。
  不枚举设备、不制定安全策略、不查询协议列表；构造函数不执行 I/O。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef NVME_COMMAND_H_
#define NVME_COMMAND_H_

extern "C" {
#include <Uefi.h>
#include <Protocol/NvmExpressPassthru.h>
#include <Protocol/StorageSecurityCommand.h>
}

struct NVME_IDENTITY {
    CHAR8 Serial[21];
    CHAR8 Model[41];
    CHAR8 Firmware[9];
    BOOLEAN SecuritySendReceiveSupported;
};

class NVMeCommand {
public:
    static constexpr UINT64 DefaultTimeout = 50000000; // 5 秒，单位为 100 ns

    // 借用已选定控制器的协议接口，仅在 ExitBootServices 前使用。
    // 构造函数不执行 I/O；调用者负责串行访问并保证协议接口的生命周期。
    explicit NVMeCommand(IN EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *Controller);
    NVMeCommand(const NVMeCommand&) = delete;
    NVMeCommand& operator=(const NVMeCommand&) = delete;

    /*
     * 有长度限制的同步 Admin 命令传输，NSID=0。
     * 当前仅支持 Identify、Security Send 和 Security Receive。
     * Send 时 Data 为输入，其余命令为输出；失败时 Transferred=0。
     */
    EFI_STATUS Command(
        IN UINT8 Opcode, IN UINT32 Cdw10, IN UINT32 Cdw11,
        IN UINT8 Flags, IN OUT VOID *Data, IN UINT32 Size, IN UINT64 Timeout,
        OUT UINT32 *Transferred
    );

    /*
     * ProtocolSpecific 使用主机字节序的数值，调用者无需交换字节。
     * 这些基础传输接口不查询协议支持情况、不认证、不重试、
     * 不解释载荷，也不选择安全操作。
     * Send 支持 Size=0、Data=NULL 的无载荷命令；Receive 仍要求非零长度。
     *
     * 说白了就是 Command(NVME_ADMIN_SECURITY_SEND_CMD, ...) 以及
     * Command(NVME_ADMIN_SECURITY_RECV_CMD, ...) Wrapper
     */

    EFI_STATUS Send(
        IN UINT8 Protocol, IN UINT16 ProtocolSpecific, IN UINTN Size, IN CONST VOID *Data,
        IN UINT64 Timeout = DefaultTimeout
    );
    EFI_STATUS Receive(
        IN UINT8 Protocol, IN UINT16 ProtocolSpecific, IN UINTN Size, OUT VOID *Data,
        OUT UINTN *Transferred, IN UINT64 Timeout = DefaultTimeout
    );
    EFI_STATUS ReadIdentity(OUT NVME_IDENTITY *Identity);

    /*
     * 简单来说这东西就是要构造一个 EFI_STORAGE_SECURITY_COMMAND_PROTOCOL 
     * 给 OpalStartSession() 之类的函数用，因为 OpalStartSession() 等函数
     * 需要调用里面的 ->SendData 和 ->RecvData 再由我们这边实现（最终是走
     * Send()/Receive() 然后 Security Send / Receive 命令
     * 因为要实现的功能不多，所以例如 NSID 在 Command() 里面固定是 0
     *
     * 具体 stub 在下面 _SscpSend() 和 _SscpReceive()，MediaId 固定只吃 0
     */
    EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *GetSecurityCommandProtocol();
    UINTN GetIoAlign() const;

private:
    struct TRANSPORT {
        EFI_STORAGE_SECURITY_COMMAND_PROTOCOL Protocol; // 首成员，供回调还原所属对象
        NVMeCommand *Owner;
    };
    EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *_controller;
    TRANSPORT _transport;

    EFI_STATUS _ValidateController() const;
    static EFI_STATUS EFIAPI _SscpSend(
        IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *This, IN UINT32 MediaId, IN UINT64 Timeout,
        IN UINT8 Protocol, IN UINT16 Specific, IN UINTN Size, IN VOID *Data
    );
    static EFI_STATUS EFIAPI _SscpReceive(
        IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *This, IN UINT32 MediaId, IN UINT64 Timeout,
        IN UINT8 Protocol, IN UINT16 Specific, IN UINTN Size, OUT VOID *Data, OUT UINTN *Transferred
    );
};

#endif
