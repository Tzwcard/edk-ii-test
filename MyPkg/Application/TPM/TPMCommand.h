/** @file
  通过调用者指定的 EFI_TCG2_PROTOCOL 发送有长度限制的 TPM 2.0 命令。
  构造函数不执行 I/O；不查找协议、不创建持久句柄、不自动写入 PCR。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef TPM_COMMAND_H_
#define TPM_COMMAND_H_

#include "../Util/ValueAccess.h"

extern "C" {
#include <Uefi.h>
#include <Protocol/Tcg2Protocol.h>
}

#define TPM_SHA256_DIGEST_SIZE 32
#define TPM_PCR_COUNT 24
#define TPM_EVENT_DATA_MAX 256

class TPMCommand {
  public:
    TPMCommand();
    ~TPMCommand();
    TPMCommand(const TPMCommand &) = delete;
    TPMCommand &operator=(const TPMCommand &) = delete;

    EFI_STATUS ReadPcr(
        IN EFI_TCG2_PROTOCOL *Tcg2,
        IN UINT32 PcrIndex,
        OUT UINT8 Digest[TPM_SHA256_DIGEST_SIZE],
        OUT UINT32 *TpmRc,
        OUT UINT32 *UpdateCounter = NULL);
    // 仅调用一次 SubmitCommand，TPM 返回忙状态时也不重试。
    // Digest 为已计算的 SHA256 摘要；仅扩展 SHA256 bank。
    // 不更新固件事件日志，不复位 PCR。
    // 失败或超时不能证明 PCR 未改变，调用者不得盲目重试。
    EFI_STATUS ExtendPcr(
        IN EFI_TCG2_PROTOCOL *Tcg2,
        IN UINT32 PcrIndex,
        IN CONST UINT8 Digest[TPM_SHA256_DIGEST_SIZE],
        OUT UINT32 *TpmRc);
    // 通过 HashLogExtendEvent 对原始 Data 计算摘要，扩展活动 bank 并请求记录事件日志。
    // 调用者提供格式正确且不含秘密的事件元数据，长度为 1..256 字节。
    // 拒绝 EV_NO_ACTION；EFI_VOLUME_FULL 表示 PCR 已扩展但日志空间不足。
    // 不重试；本接口不返回原始 TPM_RC。
    EFI_STATUS MeasureAndExtend(
        IN EFI_TCG2_PROTOCOL *Tcg2,
        IN UINT32 PcrIndex,
        IN CONST VOID *Data,
        IN UINTN DataSize,
        IN UINT32 EventType,
        IN CONST UINT8 *EventData,
        IN UINT32 EventDataSize);

  protected:
    struct TPM_COMM_BODY {
        EFI_TCG2_PROTOCOL *Tcg2;
        UINT32 *TpmRc;
        UINT32 PcrBanks;
        UINTN PosSend;
        UINTN SizeSend;
        UINTN SizeResp;
        UINT8 Send[4096];
        UINT8 Resp[4096];
    };

    TPM_COMM_BODY _comm_body;
    VOID _ClearCommBody();
    EFI_STATUS _Initialize(IN EFI_TCG2_PROTOCOL *Tcg2, OUT UINT32 *TpmRc);
    BOOLEAN _SendAddU16BE(IN UINT16 Value);
    BOOLEAN _SendAddU32BE(IN UINT32 Value);
    BOOLEAN _SendAddBytes(IN CONST VOID *Data, IN UINTN Size);
    BOOLEAN _BeginCommand(IN UINT32 CommandCode, IN BOOLEAN HasAuth);
    BOOLEAN _SendAddEmptyPasswordAuthorization();
    EFI_STATUS _SubmitCommand(
        IN BOOLEAN IsAuthPolicy,
        OUT UINT32 *Handle,
        OUT VALUE_READER *Parameters,
        IN BOOLEAN AllowBusyRetry = TRUE);
    static BOOLEAN _RespReadTpm2B(
        IN OUT VALUE_READER *Reader, OUT UINT8 *Output, IN UINTN Capacity, OUT UINT16 *OutputSize);
};

#endif
