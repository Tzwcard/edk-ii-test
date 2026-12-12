/** @file
  提供对齐且有长度限制的 NVMe 传输、完成状态检查和缓冲区清零。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "NVMeCommand.h"
#include "../Util/ValueAccess.h"
extern "C" {
#include <IndustryStandard/Nvme.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
}

#include "../Util/DebugPrint.h"

namespace {
constexpr UINT32 TransferLimit = 65536;

}

NVMeCommand::NVMeCommand(IN EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL *Controller)
    : _controller(Controller), _transport{} {
    _transport.Protocol.SendData = _SscpSend;
    _transport.Protocol.ReceiveData = _SscpReceive;
    _transport.Owner = this;
}

EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *NVMeCommand::GetSecurityCommandProtocol() {
    return &_transport.Protocol;
}

UINTN NVMeCommand::GetIoAlign() const {
    return _controller != NULL && _controller->Mode != NULL ? _controller->Mode->IoAlign : 1;
}

EFI_STATUS NVMeCommand::_ValidateController() const {
    if (_controller == NULL || _controller->Mode == NULL || _controller->PassThru == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    UINTN Alignment = _controller->Mode->IoAlign;
    return Alignment > 1 && (Alignment & (Alignment - 1)) != 0 ? EFI_UNSUPPORTED : EFI_SUCCESS;
}

EFI_STATUS NVMeCommand::Command(
    IN UINT8 Opcode, IN UINT32 Cdw10, IN UINT32 Cdw11, IN UINT8 Flags,
    IN OUT VOID *Data, IN UINT32 Size, IN UINT64 Timeout, OUT UINT32 *Transferred
) {
    if (Transferred == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    *Transferred = 0;
    EFI_STATUS Status = _ValidateController();
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    // 只实现 Identify (06h)、Security Send/Recv (81h, 82h)
    if (Opcode != NVME_ADMIN_IDENTIFY_CMD
        && Opcode != NVME_ADMIN_SECURITY_SEND_CMD
        && Opcode != NVME_ADMIN_SECURITY_RECEIVE_CMD) {
        return EFI_UNSUPPORTED;
    }
    BOOLEAN NoData = Opcode == NVME_ADMIN_SECURITY_SEND_CMD && Size == 0 && Data == NULL;
    if ((!NoData && (Data == NULL || Size == 0)) ||
        (Size == 0 && Data != NULL) || Size > TransferLimit) {
        return EFI_INVALID_PARAMETER;
    }
    UINTN Pages = EFI_SIZE_TO_PAGES(Size);
    UINTN Alignment = MAX((UINTN)_controller->Mode->IoAlign, (UINTN)EFI_PAGE_SIZE);
    VOID *Buffer = NULL;
    if (!NoData) {
        Buffer = AllocateAlignedPages(Pages, Alignment);
        if (Buffer == NULL) {
            return EFI_OUT_OF_RESOURCES;
        }
        ZeroMem(Buffer, EFI_PAGES_TO_SIZE(Pages));
        if (Opcode == NVME_ADMIN_SECURITY_SEND_CMD) {
            CopyMem(Buffer, Data, Size);
        }
    }
    EFI_NVM_EXPRESS_COMMAND NvmeCommand = {};
    EFI_NVM_EXPRESS_COMPLETION Completion = {};
    EFI_NVM_EXPRESS_PASS_THRU_COMMAND_PACKET Packet = {};

    NvmeCommand.Cdw0.Opcode = Opcode;
    NvmeCommand.Nsid        = 0;
    NvmeCommand.Cdw10       = Cdw10;
    NvmeCommand.Cdw11       = Cdw11;
    NvmeCommand.Flags       = Flags;

    Packet.QueueType      = NVME_ADMIN_QUEUE;
    Packet.CommandTimeout = Timeout;
    Packet.NvmeCmd        = &NvmeCommand;
    Packet.NvmeCompletion = &Completion;
    Packet.TransferBuffer = Buffer;
    Packet.TransferLength = Size;

    Status = _controller->PassThru(_controller, 0, &Packet, NULL);
    NVME_CQ Cq = {};
    STATIC_ASSERT(sizeof(Cq) == sizeof(Completion), "NVMe completion size");
    CopyMem(&Cq, &Completion, sizeof(Cq));
    if (Status == EFI_SUCCESS && (Cq.Sct != 0 || Cq.Sc != 0)) {
        LOG_E("NVMe command %02x failed: SCT=%u SC=0x%02x\r\n", Opcode, (UINT32)Cq.Sct, (UINT16)Cq.Sc);
        Status = EFI_DEVICE_ERROR;
    } else if (Status != EFI_SUCCESS && !EFI_ERROR(Status)) {
        Status = EFI_DEVICE_ERROR;
    }
    if (Status == EFI_SUCCESS) {
        if ((!NoData && Packet.TransferLength == 0) || Packet.TransferLength > Size ||
            (Opcode == NVME_ADMIN_SECURITY_SEND_CMD && Packet.TransferLength != Size)) {
            LOG_E("Unexpected NVMe command %02x response length: %u / %u bytes\r\n",
                Opcode,
                Packet.TransferLength,
                (UINT32)Size
            );
            Status = EFI_COMPROMISED_DATA;
        } else {
            if (Opcode != NVME_ADMIN_SECURITY_SEND_CMD) {
                CopyMem(Data, Buffer, Packet.TransferLength);
            }
            *Transferred = Packet.TransferLength;
        }
    }
    if (Buffer != NULL) {
        ZeroMem(Buffer, EFI_PAGES_TO_SIZE(Pages));
        FreeAlignedPages(Buffer, Pages);
    }
    return Status;
}

EFI_STATUS NVMeCommand::Send(
    IN UINT8 Protocol, IN UINT16 ProtocolSpecific, IN UINTN Size, IN CONST VOID *Data,
    IN UINT64 Timeout
) {
    if (Size > TransferLimit || (Size == 0 && Data != NULL)) {
        return EFI_INVALID_PARAMETER;
    }
    UINT32 Transferred;
    return Command(NVME_ADMIN_SECURITY_SEND_CMD,
        ((UINT32)Protocol << 24) | ((UINT32)ProtocolSpecific << 8),
        (UINT32)Size, CDW10_VALID | CDW11_VALID, (VOID *)Data, (UINT32)Size, Timeout, &Transferred);
}

EFI_STATUS NVMeCommand::Receive(
    IN UINT8 Protocol, IN UINT16 ProtocolSpecific, IN UINTN Size, OUT VOID *Data,
    OUT UINTN *Transferred, IN UINT64 Timeout
) {
    if (Transferred == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    *Transferred = 0;
    if (Size == 0 || Size > TransferLimit || Data == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    ZeroMem(Data, Size);
    UINT32 Actual;
    EFI_STATUS Status = Command(NVME_ADMIN_SECURITY_RECEIVE_CMD,
        ((UINT32)Protocol << 24) | ((UINT32)ProtocolSpecific << 8),
        (UINT32)Size, CDW10_VALID | CDW11_VALID, Data, (UINT32)Size, Timeout, &Actual);
    if (Status == EFI_SUCCESS) {
        *Transferred = Actual;
    }
    return Status;
}

EFI_STATUS EFIAPI NVMeCommand::_SscpSend(
    IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *This, IN UINT32 MediaId, IN UINT64 Timeout,
    IN UINT8 Protocol, IN UINT16 Specific, IN UINTN Size, IN VOID *Data
) {
    if (This == NULL || MediaId != 0) {
        return EFI_INVALID_PARAMETER;
    }
    NVMeCommand *Self = ((TRANSPORT *)This)->Owner;
    return Self->Send(Protocol, SwapBytes16(Specific), Size, Data, Timeout);
}

EFI_STATUS EFIAPI NVMeCommand::_SscpReceive(
    IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *This, IN UINT32 MediaId, IN UINT64 Timeout,
    IN UINT8 Protocol, IN UINT16 Specific, IN UINTN Size, OUT VOID *Data, OUT UINTN *Transferred
) {
    if (Transferred == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    *Transferred = 0;
    if (This == NULL || MediaId != 0) {
        return EFI_INVALID_PARAMETER;
    }
    NVMeCommand *Self = ((TRANSPORT *)This)->Owner;
    return Self->Receive(Protocol, SwapBytes16(Specific), Size, Data, Transferred, Timeout);
}

EFI_STATUS NVMeCommand::ReadIdentity(OUT NVME_IDENTITY *Identity) {
    if (Identity == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    ZeroMem(Identity, sizeof(*Identity));
    UINT8 Buffer[4096] = {};
    UINT32 Transferred;
    EFI_STATUS Status = Command(NVME_ADMIN_IDENTIFY_CMD, 1, 0, CDW10_VALID,
        Buffer, sizeof(Buffer), DefaultTimeout, &Transferred);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (Transferred != sizeof(Buffer)) {
        return EFI_COMPROMISED_DATA;
    }

    // 输出结构已清零，各文本数组比协议字段多一个字节，保留末尾 NUL。
    GetText(Identity->Serial,   Buffer + 4 , 20); // Identify.Sn：序列号
    GetText(Identity->Model,    Buffer + 24, 40); // Identify.Mn：型号
    GetText(Identity->Firmware, Buffer + 64, 8);  // Identify.Fr：固件版本

    Identity->SecuritySendReceiveSupported = (Buffer[256] & BIT0) != 0; // Identify.Oacs：安全收发命令支持位
    return EFI_SUCCESS;
}
