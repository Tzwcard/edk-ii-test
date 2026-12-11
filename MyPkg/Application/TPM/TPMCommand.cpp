/** @file
  TPM 命令组包、响应解析、PCR 读取及显式 SHA256 PCR 扩展。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "TPMCommand.h"
#include "../Util/ValueAccess.h"
extern "C" {
#include <IndustryStandard/Tpm20.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiBootServicesTableLib.h>
}

namespace {
constexpr UINTN HeaderSize = 10;
constexpr UINTN PasswordAuthFixedSize = 9;
} // namespace

TPMCommand::TPMCommand() {
    _ClearCommBody();
}

TPMCommand::~TPMCommand() {
    _ClearCommBody();
}

VOID TPMCommand::_ClearCommBody() {
    ZeroMem(&_comm_body, sizeof(_comm_body));
}

/* SEND WRITE */
BOOLEAN TPMCommand::_SendAddBytes(IN CONST VOID *Data, IN UINTN Size) {
    if (_comm_body.PosSend > _comm_body.SizeSend || Size > _comm_body.SizeSend - _comm_body.PosSend
        || (Data == NULL && Size != 0)) {
        return FALSE;
    }
    if (Size != 0) {
        CopyMem(_comm_body.Send + _comm_body.PosSend, Data, Size);
    }
    _comm_body.PosSend += Size;
    return TRUE;
}

BOOLEAN TPMCommand::_SendAddU16BE(IN UINT16 Value) {
    UINT8 Bytes[2];
    PutBe16(Bytes, Value);
    return _SendAddBytes(Bytes, sizeof(Bytes));
}

BOOLEAN TPMCommand::_SendAddU32BE(IN UINT32 Value) {
    UINT8 Bytes[4];
    PutBe32(Bytes, Value);
    return _SendAddBytes(Bytes, sizeof(Bytes));
}

BOOLEAN TPMCommand::_RespReadTpm2B(
    IN OUT VALUE_READER *Reader, OUT UINT8 *Output, IN UINTN Capacity, OUT UINT16 *OutputSize) {
    CONST UINT8 *Start;
    if (!ReadBytes(Reader, 2, &Start)) {
        return FALSE;
    }
    UINTN Length = GetBe16(Start);
    if (!ReadBytes(Reader, Length, NULL)) {
        return FALSE;
    }
    if (Output != NULL) {
        if (Length + 2 > Capacity) {
            return FALSE;
        }
        CopyMem(Output, Start, Length + 2);
    }
    if (OutputSize != NULL) {
        *OutputSize = (UINT16)(Length + 2);
    }
    return TRUE;
}

/* Command construction */
BOOLEAN TPMCommand::_BeginCommand(IN UINT32 CommandCode, IN BOOLEAN HasAuth) {
    ZeroMem(_comm_body.Send, sizeof(_comm_body.Send));
    ZeroMem(_comm_body.Resp, sizeof(_comm_body.Resp));
    _comm_body.PosSend = 0;
    return _SendAddU16BE(HasAuth ? TPM_ST_SESSIONS : TPM_ST_NO_SESSIONS)
        && _SendAddU32BE(0)
        && _SendAddU32BE(CommandCode);
}

BOOLEAN TPMCommand::_SendAddEmptyPasswordAuthorization() {
    UINT8 Attributes = 0;
    return _SendAddU32BE((UINT32)PasswordAuthFixedSize)
        && _SendAddU32BE(TPM_RS_PW)
        && _SendAddU16BE(0)
        && _SendAddBytes(&Attributes, 1)
        && _SendAddU16BE(0);
}

/*
 * 将组装好的命令（Send内的data）finalize 一个完整 command 命令发送
 */
EFI_STATUS TPMCommand::_SubmitCommand(
    IN BOOLEAN IsAuthPolicy,
    OUT UINT32 *Handle,
    OUT VALUE_READER *Parameters,
    IN BOOLEAN AllowBusyRetry) {
    if (_comm_body.Tcg2 == NULL || _comm_body.TpmRc == NULL || Parameters == NULL) {
        return EFI_NOT_READY;
    }
    if (Handle != NULL) {
        *Handle = 0;
    }
    *Parameters = VALUE_READER{};
    UINT32 CommandSize = (UINT32)_comm_body.PosSend;
    if (CommandSize < HeaderSize || CommandSize > _comm_body.SizeSend) {
        return EFI_BAD_BUFFER_SIZE;
    }
    BOOLEAN HasAuth = GetBe16(_comm_body.Send) == TPM_ST_SESSIONS;
    PutBe32(_comm_body.Send + 2, CommandSize);
    UINTN Length = 0;
    for (UINTN Attempt = 0; Attempt < 50; Attempt++) {
        ZeroMem(_comm_body.Resp, sizeof(_comm_body.Resp));
        *_comm_body.TpmRc = MAX_UINT32;
        EFI_STATUS Status = _comm_body.Tcg2->SubmitCommand(
            _comm_body.Tcg2,
            CommandSize,
            _comm_body.Send,
            (UINT32)_comm_body.SizeResp,
            _comm_body.Resp);
        if (EFI_ERROR(Status)) {
            return Status;
        }
        if (Status != EFI_SUCCESS) {
            return EFI_DEVICE_ERROR;
        }
        Length = GetBe32(_comm_body.Resp + 2);
        if (Length < HeaderSize || Length > _comm_body.SizeResp) {
            return EFI_COMPROMISED_DATA;
        }
        UINT16 Tag = GetBe16(_comm_body.Resp);
        if (Tag != TPM_ST_NO_SESSIONS && Tag != TPM_ST_SESSIONS) {
            return EFI_COMPROMISED_DATA;
        }
        *_comm_body.TpmRc = GetBe32(_comm_body.Resp + 6);
        if (*_comm_body.TpmRc != TPM_RC_RETRY && *_comm_body.TpmRc != TPM_RC_YIELDED
            && *_comm_body.TpmRc != TPM_RC_TESTING) {
            break;
        }
        if (Tag != TPM_ST_NO_SESSIONS || Length != HeaderSize) {
            return EFI_COMPROMISED_DATA;
        }
        if (!AllowBusyRetry || Attempt + 1 == 50) {
            return EFI_NOT_READY;
        }
        if (gBS == NULL || gBS->Stall == NULL) {
            return EFI_UNSUPPORTED;
        }
        Status = gBS->Stall(100000);
        if (Status != EFI_SUCCESS) {
            return EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
        }
    }
    if (*_comm_body.TpmRc != TPM_RC_SUCCESS) {
        return EFI_DEVICE_ERROR;
    }
    if (GetBe16(_comm_body.Resp) != (HasAuth ? TPM_ST_SESSIONS : TPM_ST_NO_SESSIONS)) {
        return EFI_COMPROMISED_DATA;
    }
    VALUE_READER Header = {_comm_body.Resp, Length, HeaderSize};
    if (Handle != NULL) {
        if (!ReadBe32(&Header, Handle)) {
            return EFI_COMPROMISED_DATA;
        }
        if ((*Handle & 0xFF000000U)
            != (GetBe32(_comm_body.Send + 6) == TPM_CC_StartAuthSession ? 0x03000000U
                                                                        : 0x80000000U)) {
            *Handle = 0;
            return EFI_COMPROMISED_DATA;
        }
    }
    if (HasAuth) {
        UINT32 ParameterSize;
        if (!ReadBe32(&Header, &ParameterSize) || ParameterSize > Length - Header.Offset) {
            return EFI_COMPROMISED_DATA;
        }
        *Parameters = VALUE_READER{_comm_body.Resp + Header.Offset, ParameterSize, 0};
        VALUE_READER Auth = {
            _comm_body.Resp + Header.Offset + ParameterSize,
            Length - Header.Offset - ParameterSize,
            0};
        UINT16 NonceSize;
        CONST UINT8 *Attributes;
        if (!_RespReadTpm2B(&Auth, NULL, 0, &NonceSize)
            || NonceSize != (IsAuthPolicy ? TPM_SHA256_DIGEST_SIZE + 2 : 2)
            || !ReadBytes(&Auth, 1, &Attributes) || (*Attributes & ~1U) != 0
            || !_RespReadTpm2B(&Auth, NULL, 0, NULL) || Auth.Offset != (UINTN)NonceSize + 3
            || Auth.Offset != Auth.Length) {
            return EFI_COMPROMISED_DATA;
        }
    } else {
        *Parameters = VALUE_READER{_comm_body.Resp + Header.Offset, Length - Header.Offset, 0};
    }
    return EFI_SUCCESS;
}

// 验 TCG2 PROTO，获取 Capabilities
EFI_STATUS TPMCommand::_Initialize(IN EFI_TCG2_PROTOCOL *Tcg2, OUT UINT32 *TpmRc) {
    _ClearCommBody();
    if (TpmRc != NULL) {
        *TpmRc = MAX_UINT32;
    }
    if (Tcg2 == NULL || TpmRc == NULL || Tcg2->GetCapability == NULL
        || Tcg2->SubmitCommand == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    EFI_TCG2_BOOT_SERVICE_CAPABILITY Capability = {};
    Capability.Size = sizeof(Capability);
    EFI_STATUS Status = Tcg2->GetCapability(Tcg2, &Capability);
    if (Status != EFI_SUCCESS) {
        return EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
    }
    if (!Capability.TPMPresentFlag || Capability.MaxCommandSize < 512
        || Capability.MaxResponseSize < 512) {
        return EFI_UNSUPPORTED;
    }
    _comm_body.Tcg2 = Tcg2;
    _comm_body.TpmRc = TpmRc;
    _comm_body.PcrBanks = Capability.ActivePcrBanks;
    _comm_body.SizeSend = MIN((UINTN)Capability.MaxCommandSize, sizeof(_comm_body.Send));
    _comm_body.SizeResp = MIN((UINTN)Capability.MaxResponseSize, sizeof(_comm_body.Resp));
    return EFI_SUCCESS;
}

// 发送 TPM_CC_PCR_Read 命令
EFI_STATUS TPMCommand::ReadPcr(
    IN EFI_TCG2_PROTOCOL *Tcg2,
    IN UINT32 PcrIndex,
    OUT UINT8 Digest[TPM_SHA256_DIGEST_SIZE],
    OUT UINT32 *TpmRc,
    OUT UINT32 *UpdateCounter) {
    if (TpmRc != NULL) {
        *TpmRc = MAX_UINT32;
    }
    if (Digest != NULL) {
        ZeroMem(Digest, TPM_SHA256_DIGEST_SIZE);
    }
    if (UpdateCounter != NULL) {
        *UpdateCounter = 0;
    }
    if (Digest == NULL || PcrIndex >= TPM_PCR_COUNT) {
        return EFI_INVALID_PARAMETER;
    }
    EFI_STATUS Status = _Initialize(Tcg2, TpmRc);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    VALUE_READER Parameters = {};
    CONST UINT8 *Data;
    UINT32 Counter, Count;
    UINT8 Bitmap[3] = {};
    UINT8 BitmapSize = sizeof(Bitmap);
    Bitmap[PcrIndex / 8] = (UINT8)(1U << (PcrIndex % 8));
    if ((_comm_body.PcrBanks & EFI_TCG2_BOOT_HASH_ALG_SHA256) == 0) {
        Status = EFI_UNSUPPORTED;
    } else if (
        !_BeginCommand(TPM_CC_PCR_Read, FALSE)
        || !_SendAddU32BE(1)
        || !_SendAddU16BE(TPM_ALG_SHA256)
        || !_SendAddBytes(&BitmapSize, 1)
        || !_SendAddBytes(Bitmap, sizeof(Bitmap))) {
        Status = EFI_BAD_BUFFER_SIZE;
    } else {
        Status = _SubmitCommand(FALSE, NULL, &Parameters);
        if (Status == EFI_SUCCESS) {
            if (!ReadBe32(&Parameters, &Counter)
                || !ReadBe32(&Parameters, &Count)
                || Count != 1
                || !ReadBytes(&Parameters, 6, &Data)
                || GetBe16(Data) != TPM_ALG_SHA256
                || Data[2] != 3
                || CompareMem(Data + 3, Bitmap, 3) != 0
                || !ReadBe32(&Parameters, &Count)
                || Count != 1
                || !ReadBytes(&Parameters, 2, &Data)
                || GetBe16(Data) != TPM_SHA256_DIGEST_SIZE
                || !ReadBytes(&Parameters, TPM_SHA256_DIGEST_SIZE, &Data)
                || Parameters.Offset != Parameters.Length) {
                Status = EFI_COMPROMISED_DATA;
            } else {
                CopyMem(Digest, Data, TPM_SHA256_DIGEST_SIZE);
                if (UpdateCounter != NULL) {
                    *UpdateCounter = Counter;
                }
            }
        }
    }
    _ClearCommBody();
    return Status;
}

EFI_STATUS TPMCommand::ExtendPcr(
    IN EFI_TCG2_PROTOCOL *Tcg2,
    IN UINT32 PcrIndex,
    IN CONST UINT8 Digest[TPM_SHA256_DIGEST_SIZE],
    OUT UINT32 *TpmRc) {
    if (TpmRc != NULL) {
        *TpmRc = MAX_UINT32;
    }
    if (Digest == NULL || PcrIndex >= TPM_PCR_COUNT) {
        return EFI_INVALID_PARAMETER;
    }
    EFI_STATUS Status = _Initialize(Tcg2, TpmRc);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    VALUE_READER Parameters = {};
    if ((_comm_body.PcrBanks & EFI_TCG2_BOOT_HASH_ALG_SHA256) == 0) {
        Status = EFI_UNSUPPORTED;
    } else if (
        !_BeginCommand(TPM_CC_PCR_Extend, TRUE)
        || !_SendAddU32BE(PcrIndex)
        || !_SendAddEmptyPasswordAuthorization()
        || !_SendAddU32BE(1)
        || !_SendAddU16BE(TPM_ALG_SHA256)
        || !_SendAddBytes(Digest, TPM_SHA256_DIGEST_SIZE)) {
        Status = EFI_BAD_BUFFER_SIZE;
    } else {
        Status = _SubmitCommand(FALSE, NULL, &Parameters, FALSE);
        if (Status == EFI_SUCCESS && Parameters.Offset != Parameters.Length) {
            Status = EFI_COMPROMISED_DATA;
        }
    }
    _ClearCommBody();
    return Status;
}

EFI_STATUS TPMCommand::MeasureAndExtend(
    IN EFI_TCG2_PROTOCOL *Tcg2,
    IN UINT32 PcrIndex,
    IN CONST VOID *Data,
    IN UINTN DataSize,
    IN UINT32 EventType,
    IN CONST UINT8 *EventData,
    IN UINT32 EventDataSize) {
    if (Tcg2 == NULL
        || Tcg2->GetCapability == NULL
        || Tcg2->HashLogExtendEvent == NULL
        || PcrIndex >= TPM_PCR_COUNT
        || Data == NULL
        || DataSize == 0
        || EventData == NULL
        || EventDataSize == 0
        || EventDataSize > TPM_EVENT_DATA_MAX
        || EventType == EV_NO_ACTION) {
        return EFI_INVALID_PARAMETER;
    }
    EFI_TCG2_BOOT_SERVICE_CAPABILITY Capability = {};
    Capability.Size = sizeof(Capability);
    EFI_STATUS Status = Tcg2->GetCapability(Tcg2, &Capability);
    if (Status != EFI_SUCCESS) {
        return EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
    }
    if (!Capability.TPMPresentFlag
        || (Capability.ActivePcrBanks & EFI_TCG2_BOOT_HASH_ALG_SHA256) == 0) {
        return EFI_UNSUPPORTED;
    }
    alignas(EFI_TCG2_EVENT) UINT8 Buffer[sizeof(EFI_TCG2_EVENT) + TPM_EVENT_DATA_MAX] = {};
    EFI_TCG2_EVENT *Event = (EFI_TCG2_EVENT *)Buffer;
    Event->Size = (UINT32)OFFSET_OF(EFI_TCG2_EVENT, Event) + EventDataSize;
    Event->Header.HeaderSize = sizeof(EFI_TCG2_EVENT_HEADER);
    Event->Header.HeaderVersion = EFI_TCG2_EVENT_HEADER_VERSION;
    Event->Header.PCRIndex = PcrIndex;
    Event->Header.EventType = EventType;
    CopyMem(Event->Event, EventData, EventDataSize);
    Status = Tcg2->HashLogExtendEvent(Tcg2, 0, (EFI_PHYSICAL_ADDRESS)(UINTN)Data, DataSize, Event);
    ZeroMem(Buffer, sizeof(Buffer));
    return Status == EFI_SUCCESS || EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
}
