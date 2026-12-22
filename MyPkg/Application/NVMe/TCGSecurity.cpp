/** @file
  User1 Global Range 查询、解锁及 MBR Done 设置；所有操作均由调用者显式发起。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "TCGSecurity.h"
extern "C" {
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
}

TCGSecurity::TCGSecurity(
    IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *Sscp, IN UINT32 MediaId,
    IN UINT16 BaseComId, IN UINTN IoAlign
) : _backend(Sscp), _media_id(MediaId), _base_com_id(BaseComId), _io_align(IoAlign) {
    ZeroMem(&_aligned, sizeof(_aligned));
    ZeroMem(&_session, sizeof(_session));
    ZeroMem(&_result, sizeof(_result));
    _aligned.Protocol.SendData = _AlignedSend;
    _aligned.Protocol.ReceiveData = _AlignedReceive;
    _aligned.Owner = this;
}

TCGSecurity::~TCGSecurity() {
    ZeroMem(&_session, sizeof(_session));
}

CONST TCG_SECURITY_RESULT &TCGSecurity::GetLastResult() const {
    return _result;
}

// EDK Opal 库使用栈缓冲区，此处通过对齐中转缓冲区转发请求。
// 栈缓冲区本身不保证满足后端的 IoAlign 要求。
EFI_STATUS EFIAPI TCGSecurity::_AlignedSend(
    IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *This, IN UINT32 MediaId, IN UINT64 Timeout,
    IN UINT8 Protocol, IN UINT16 Specific, IN UINTN Size, IN VOID *Data
) {
    TCGSecurity *Self = ((ALIGNED_SSCP *)This)->Owner;
    if (Data == NULL || Size == 0 || Size > 65536) {
        return EFI_INVALID_PARAMETER;
    }
    UINTN Pages = EFI_SIZE_TO_PAGES(Size);
    UINTN Alignment = MAX(Self->_io_align, (UINTN)EFI_PAGE_SIZE);
    VOID *Buffer = AllocateAlignedPages(Pages, Alignment);
    if (Buffer == NULL) {
        Self->_result.TransportStatus = EFI_OUT_OF_RESOURCES;
        return EFI_OUT_OF_RESOURCES;
    }
    CopyMem(Buffer, Data, Size);
    EFI_STATUS Status = Self->_backend->SendData(
        Self->_backend, MediaId, Timeout, Protocol, Specific, Size, Buffer
    );
    ZeroMem(Buffer, EFI_PAGES_TO_SIZE(Pages));
    FreeAlignedPages(Buffer, Pages);
    if (Status != EFI_SUCCESS) {
        Self->_result.TransportStatus = EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
    }
    return Status == EFI_SUCCESS || EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
}

EFI_STATUS EFIAPI TCGSecurity::_AlignedReceive(
    IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *This, IN UINT32 MediaId, IN UINT64 Timeout,
    IN UINT8 Protocol, IN UINT16 Specific, IN UINTN Size, OUT VOID *Data, OUT UINTN *Transferred
) {
    TCGSecurity *Self = ((ALIGNED_SSCP *)This)->Owner;
    if (Data == NULL || Transferred == NULL || Size == 0 || Size > 65536) {
        return EFI_INVALID_PARAMETER;
    }
    *Transferred = 0;
    ZeroMem(Data, Size);
    UINTN Pages = EFI_SIZE_TO_PAGES(Size);
    UINTN Alignment = MAX(Self->_io_align, (UINTN)EFI_PAGE_SIZE);
    VOID *Buffer = AllocateAlignedPages(Pages, Alignment);
    if (Buffer == NULL) {
        Self->_result.TransportStatus = EFI_OUT_OF_RESOURCES;
        return EFI_OUT_OF_RESOURCES;
    }
    ZeroMem(Buffer, EFI_PAGES_TO_SIZE(Pages));
    UINTN Actual = 0;
    EFI_STATUS Status = Self->_backend->ReceiveData(
        Self->_backend, MediaId, Timeout, Protocol, Specific, Size, Buffer, &Actual
    );
    if (Status == EFI_SUCCESS && Actual <= Size) {
        CopyMem(Data, Buffer, Actual);
        *Transferred = Actual;
    } else if (!EFI_ERROR(Status)) {
        Status = EFI_COMPROMISED_DATA;
    }
    ZeroMem(Buffer, EFI_PAGES_TO_SIZE(Pages));
    FreeAlignedPages(Buffer, Pages);
    if (Status != EFI_SUCCESS) {
        Self->_result.TransportStatus = Status;
    }
    return Status;
}

EFI_STATUS TCGSecurity::_MethodResult(IN TCG_RESULT Result, IN UINT8 MethodStatus) {
    _result.Result = Result;
    _result.MethodStatus = MethodStatus;
    if (Result == TcgResultSuccess && MethodStatus == TCG_METHOD_STATUS_CODE_SUCCESS) {
        return EFI_SUCCESS;
    }
    if (EFI_ERROR(_result.TransportStatus)) {
        return _result.TransportStatus;
    }
    return MethodStatus == TCG_METHOD_STATUS_CODE_NOT_AUTHORIZED ? EFI_ACCESS_DENIED : EFI_DEVICE_ERROR;
}

EFI_STATUS TCGSecurity::_StartUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize) {
    _result = TCG_SECURITY_RESULT{ TcgResultFailure, 0xFF, TcgResultSuccess, EFI_SUCCESS };
    if (Pin == NULL || PinSize == 0 || PinSize > 32 ||
        _backend == NULL || _backend->SendData == NULL || _backend->ReceiveData == NULL ||
        _base_com_id == 0) {
        return EFI_INVALID_PARAMETER;
    }
    if (_io_align > 1 && (_io_align & (_io_align - 1)) != 0) {
        return EFI_UNSUPPORTED;
    }
    ZeroMem(&_session, sizeof(_session));
    _session.Sscp = &_aligned.Protocol;
    _session.MediaId = _media_id;
    _session.OpalBaseComId = _base_com_id;
    UINT8 MethodStatus = 0xFF;
    // Opal 要求支持 Write=TRUE 会话，Write=FALSE 会话为可选能力；仅认证一次。
    TCG_RESULT Result = OpalStartSession(
        &_session, OPAL_UID_LOCKING_SP, TRUE, PinSize, Pin,
        OPAL_LOCKING_SP_USER1_AUTHORITY, &MethodStatus
    );
    return _MethodResult(Result, MethodStatus);
}

EFI_STATUS TCGSecurity::_EndSession(IN EFI_STATUS Status) {
    _result.EndResult = OpalEndSession(&_session);
    if (!EFI_ERROR(Status) && _result.EndResult != TcgResultSuccess) {
        return EFI_ERROR(_result.TransportStatus) ? _result.TransportStatus : EFI_DEVICE_ERROR;
    }
    return Status;
}

EFI_STATUS TCGSecurity::UnlockUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize) {
    EFI_STATUS Status = _StartUser1(Pin, PinSize);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    UINT8 MethodStatus = 0xFF;
    TCG_RESULT Result = OpalUpdateGlobalLockingRange(&_session, FALSE, FALSE, &MethodStatus);
    return _EndSession(_MethodResult(Result, MethodStatus));
}

// 请求只发送一次；接收轮询仅处理设备尚未准备好响应的情况。
// 不重发 Set、不重新认证，也不切换认证身份。
TCG_RESULT TCGSecurity::_Exchange(
    IN OUT UINT8 Buffer[512], IN UINT32 SendSize, OUT TCG_PARSE_STRUCT *Response
) {
    if (SendSize > 512) {
        return TcgResultFailureBufferTooSmall;
    }
    ZeroMem(Buffer + SendSize, 512 - SendSize);
    EFI_STATUS Status = _aligned.Protocol.SendData(
        &_aligned.Protocol, _media_id, 50000000, TCG_OPAL_SECURITY_PROTOCOL_1,
        SwapBytes16(_base_com_id), 512, Buffer
    );
    if (Status != EFI_SUCCESS) {
        return TcgResultFailure;
    }
    for (UINTN Attempt = 0; Attempt < 500; Attempt++) {
        ZeroMem(Buffer, 512);
        UINTN Transferred = 0;
        Status = _aligned.Protocol.ReceiveData(
            &_aligned.Protocol, _media_id, 50000000, TCG_OPAL_SECURITY_PROTOCOL_1,
            SwapBytes16(_base_com_id), 512, Buffer, &Transferred
        );
        TCG_COM_PACKET *Header = (TCG_COM_PACKET *)Buffer;
        if (Status != EFI_SUCCESS || Transferred < sizeof(*Header) || Transferred > 512) {
            return TcgResultFailure;
        }
        UINT32 Length = SwapBytes32(Header->LengthBE);
        if (Length > Transferred - sizeof(*Header)) {
            return TcgResultFailureBufferTooSmall;
        }
        if (Length != 0) {
            if (SwapBytes32(Header->OutstandingDataBE) != 0) {
                return TcgResultFailureBufferTooSmall;
            }
            TCG_PARSE_STRUCT Parse;
            ERROR_CHECK(TcgInitTcgParseStruct(&Parse, Buffer, (UINT32)Transferred));
            ERROR_CHECK(TcgCheckComIds(&Parse, _base_com_id, _session.ComIdExtension));
            if (SwapBytes32(Parse.CurPacket->TperSessionNumberBE) != _session.TperSessionId ||
                SwapBytes32(Parse.CurPacket->HostSessionNumberBE) != _session.HostSessionId) {
                return TcgResultFailure;
            }
            ERROR_CHECK(TcgGetMethodStatus(&Parse, &_result.MethodStatus));
            if (Response != NULL) {
                // GetMethodStatus 在副本中查找状态；读取 Get 值前显式重置解析位置。
                ERROR_CHECK(TcgInitTcgParseStruct(Response, Buffer, (UINT32)Transferred));
            }
            return _result.MethodStatus == TCG_METHOD_STATUS_CODE_SUCCESS ? TcgResultSuccess : TcgResultFailure;
        }
        if (SwapBytes32(Header->OutstandingDataBE) == 0) {
            return TcgResultFailure;
        }
        if (gBS == NULL || gBS->Stall == NULL) {
            _result.TransportStatus = EFI_UNSUPPORTED;
            return TcgResultFailure;
        }
        Status = gBS->Stall(10000);
        if (EFI_ERROR(Status)) {
            _result.TransportStatus = Status;
            return TcgResultFailure;
        }
    }
    _result.TransportStatus = EFI_TIMEOUT;
    return TcgResultFailure;
}

TCG_RESULT TCGSecurity::_GetGlobalRange(
    OUT TCG_SECURITY_GLOBAL_RANGE *Range, IN BOOLEAN IncludeEnable) {
    UINT8 Buffer[512] = {};
    UINT32 SendSize;
    TCG_CREATE_STRUCT Create;
    TCG_PARSE_STRUCT Parse;
    UINT8 FirstColumn = IncludeEnable ? 5 : 7;
    UINT8 Required = IncludeEnable ? 0x0F : 0x0C;
    ERROR_CHECK(TcgInitTcgCreateStruct(&Create, Buffer, sizeof(Buffer)));
    ERROR_CHECK(TcgStartComPacket(&Create, _base_com_id, _session.ComIdExtension));
    ERROR_CHECK(TcgStartPacket(&Create, _session.TperSessionId, _session.HostSessionId, 0, 0, 0));
    ERROR_CHECK(TcgStartSubPacket(&Create, 0));
    ERROR_CHECK(TcgStartMethodCall(&Create, OPAL_LOCKING_SP_LOCKING_GLOBALRANGE, TCG_UID_METHOD_GET));
    ERROR_CHECK(TcgStartParameters(&Create));
    ERROR_CHECK(TcgAddStartList(&Create));
    ERROR_CHECK(TcgAddStartName(&Create));
    ERROR_CHECK(TcgAddUINT8(&Create, TCG_CELL_BLOCK_START_COLUMN_NAME));
    ERROR_CHECK(TcgAddUINT8(&Create, FirstColumn)); // 完整查询从使能列开始；解锁验证只读 Locked。
    ERROR_CHECK(TcgAddEndName(&Create));
    ERROR_CHECK(TcgAddStartName(&Create));
    ERROR_CHECK(TcgAddUINT8(&Create, TCG_CELL_BLOCK_END_COLUMN_NAME));
    ERROR_CHECK(TcgAddUINT8(&Create, 8)); // WriteLocked 列
    ERROR_CHECK(TcgAddEndName(&Create));
    ERROR_CHECK(TcgAddEndList(&Create));
    ERROR_CHECK(TcgEndParameters(&Create));
    ERROR_CHECK(TcgEndMethodCall(&Create));
    ERROR_CHECK(TcgEndSubPacket(&Create));
    ERROR_CHECK(TcgEndPacket(&Create));
    ERROR_CHECK(TcgEndComPacket(&Create, &SendSize));
    ERROR_CHECK(_Exchange(Buffer, SendSize, &Parse));
    BOOLEAN Values[4] = {};
    ERROR_CHECK(TcgGetNextStartList(&Parse));
    ERROR_CHECK(TcgGetNextStartList(&Parse));
    UINT8 Seen = 0;
    BOOLEAN Ended = FALSE;
    // 最多四列加一个 EndList；提前结束也须检查必需列，不补默认值。
    for (UINTN Index = 0; Index <= 4; Index++) {
        TCG_TOKEN Token;
        ERROR_CHECK(TcgGetNextToken(&Parse, &Token));
        if (Token.Type == TcgTokenTypeEndList) {
            Ended = TRUE;
            break;
        }
        if (Token.Type != TcgTokenTypeStartName || Index == 4) {
            DEBUG((DEBUG_ERROR, "TCG GlobalRange Get: unexpected token=%u, seen=0x%x\n",
                   Token.Type, Seen));
            return TcgResultFailure;
        }
        UINT32 Column;
        ERROR_CHECK(TcgGetNextUINT32(&Parse, &Column));
        if (Column < FirstColumn || Column > 8 || (Seen & (1U << (Column - 5))) != 0) {
            DEBUG((DEBUG_ERROR, "TCG GlobalRange Get: unexpected/duplicate column=%u\n", Column));
            return TcgResultFailure;
        }
        Seen |= (UINT8)(1U << (Column - 5));
        ERROR_CHECK(TcgGetNextBOOLEAN(&Parse, &Values[Column - 5]));
        DEBUG((DEBUG_INFO, "TCG GlobalRange Get: column=%u value=%u\n",
               Column, Values[Column - 5]));
        ERROR_CHECK(TcgGetNextEndName(&Parse));
    }
    if (!Ended || Seen != Required) {
        DEBUG((DEBUG_ERROR,
               "TCG GlobalRange Get: incomplete columns, requested=%u..8 seen=0x%x missing=0x%x\n",
               FirstColumn, Seen, Required & ~Seen));
        return TcgResultFailure;
    }
    ERROR_CHECK(TcgGetNextEndList(&Parse));
    ERROR_CHECK(TcgGetNextEndOfData(&Parse));
    *Range = TCG_SECURITY_GLOBAL_RANGE{ Values[0], Values[1], Values[2], Values[3] };
    return TcgResultSuccess;
}

EFI_STATUS TCGSecurity::ReadGlobalRangeUser1(
    IN CONST UINT8 *Pin, IN UINT32 PinSize, OUT TCG_SECURITY_GLOBAL_RANGE *Range
) {
    if (Range == NULL) {
        _result = TCG_SECURITY_RESULT{ TcgResultFailure, 0xFF, TcgResultSuccess, EFI_SUCCESS };
        return EFI_INVALID_PARAMETER;
    }
    ZeroMem(Range, sizeof(*Range));
    EFI_STATUS Status = _StartUser1(Pin, PinSize);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    TCG_SECURITY_GLOBAL_RANGE Parsed = {};
    _result.MethodStatus = 0xFF;
    TCG_RESULT Result = _GetGlobalRange(&Parsed);
    Status = _EndSession(_MethodResult(Result, _result.MethodStatus));
    if (Status == EFI_SUCCESS) {
        *Range = Parsed;
    }
    return Status;
}

EFI_STATUS TCGSecurity::UnlockAndVerifyUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize) {
    EFI_STATUS Status = _StartUser1(Pin, PinSize);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    UINT8 MethodStatus = 0xFF;
    TCG_RESULT Result = OpalUpdateGlobalLockingRange(&_session, FALSE, FALSE, &MethodStatus);
    Status = _MethodResult(Result, MethodStatus);
    if (Status == EFI_SUCCESS) {
        TCG_SECURITY_GLOBAL_RANGE Range = {};
        _result.MethodStatus = 0xFF;
        Result = _GetGlobalRange(&Range, FALSE);
        Status = _MethodResult(Result, _result.MethodStatus);
        if (Status == EFI_SUCCESS && (Range.ReadLocked || Range.WriteLocked)) {
            Status = EFI_DEVICE_ERROR;
        }
    }
    return _EndSession(Status);
}

TCG_RESULT TCGSecurity::_SetMbrDone(VOID) {
    UINT8 Buffer[512] = {};
    UINT32 SendSize;
    TCG_CREATE_STRUCT Create;
    // 使用已由 PoC 测试的令牌序列：MBRControl UID、Set Values、Done 列（2）。
    ERROR_CHECK(TcgInitTcgCreateStruct(&Create, Buffer, sizeof(Buffer)));
    ERROR_CHECK(TcgStartComPacket(&Create, _base_com_id, _session.ComIdExtension));
    ERROR_CHECK(TcgStartPacket(&Create, _session.TperSessionId, _session.HostSessionId, 0, 0, 0));
    ERROR_CHECK(TcgStartSubPacket(&Create, 0));
    ERROR_CHECK(TcgStartMethodCall(&Create, TCG_TO_UID(0, 0, 8, 3, 0, 0, 0, 1), TCG_UID_METHOD_SET));
    ERROR_CHECK(TcgStartParameters(&Create));
    ERROR_CHECK(TcgAddStartName(&Create));
    ERROR_CHECK(TcgAddUINT8(&Create, 1)); // Values 参数
    ERROR_CHECK(TcgAddStartList(&Create));
    ERROR_CHECK(TcgAddStartName(&Create));
    ERROR_CHECK(TcgAddUINT8(&Create, 2)); // 仅设置 Done 列
    ERROR_CHECK(TcgAddBOOLEAN(&Create, TRUE));
    ERROR_CHECK(TcgAddEndName(&Create));
    ERROR_CHECK(TcgAddEndList(&Create));
    ERROR_CHECK(TcgAddEndName(&Create));
    ERROR_CHECK(TcgEndParameters(&Create));
    ERROR_CHECK(TcgEndMethodCall(&Create));
    ERROR_CHECK(TcgEndSubPacket(&Create));
    ERROR_CHECK(TcgEndPacket(&Create));
    ERROR_CHECK(TcgEndComPacket(&Create, &SendSize));
    TCG_RESULT Result = _Exchange(Buffer, SendSize);
    ZeroMem(Buffer, sizeof(Buffer));
    return Result;
}

EFI_STATUS TCGSecurity::MbrDoneUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize) {
    EFI_STATUS Status = _StartUser1(Pin, PinSize);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    _result.MethodStatus = 0xFF;
    TCG_RESULT Result = _SetMbrDone();
    return _EndSession(_MethodResult(Result, _result.MethodStatus));
}
