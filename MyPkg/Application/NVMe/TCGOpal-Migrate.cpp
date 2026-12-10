/** @file
  Only User1 unlock and User1 MBR Done. No physical operations run automatically.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "TCGOpal-Migrate.h"
extern "C" {
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
}

TCGOpalMigrate::TCGOpalMigrate(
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

TCGOpalMigrate::~TCGOpalMigrate() {
    _Wipe(&_session, sizeof(_session));
}

VOID TCGOpalMigrate::_Wipe(IN OUT VOID *Data, IN UINTN Size) {
    volatile UINT8 *Byte = (volatile UINT8 *)Data;
    if (Byte != NULL) {
        while (Size-- != 0) {
            *Byte++ = 0;
        }
    }
}

CONST TCG_OPAL_MIGRATE_RESULT &TCGOpalMigrate::GetLastResult() const {
    return _result;
}

// The EDK Opal library uses stack buffers. Forward through the same aligned
// bounce-buffer approach as OpalTest; never assume those stack buffers satisfy IoAlign.
EFI_STATUS EFIAPI TCGOpalMigrate::_AlignedSend(
    IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *This, IN UINT32 MediaId, IN UINT64 Timeout,
    IN UINT8 Protocol, IN UINT16 Specific, IN UINTN Size, IN VOID *Data
) {
    TCGOpalMigrate *Self = ((ALIGNED_SSCP *)This)->Owner;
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
    _Wipe(Buffer, EFI_PAGES_TO_SIZE(Pages));
    FreeAlignedPages(Buffer, Pages);
    if (Status != EFI_SUCCESS) {
        Self->_result.TransportStatus = EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
    }
    return Status == EFI_SUCCESS || EFI_ERROR(Status) ? Status : EFI_DEVICE_ERROR;
}

EFI_STATUS EFIAPI TCGOpalMigrate::_AlignedReceive(
    IN EFI_STORAGE_SECURITY_COMMAND_PROTOCOL *This, IN UINT32 MediaId, IN UINT64 Timeout,
    IN UINT8 Protocol, IN UINT16 Specific, IN UINTN Size, OUT VOID *Data, OUT UINTN *Transferred
) {
    TCGOpalMigrate *Self = ((ALIGNED_SSCP *)This)->Owner;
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
    _Wipe(Buffer, EFI_PAGES_TO_SIZE(Pages));
    FreeAlignedPages(Buffer, Pages);
    if (Status != EFI_SUCCESS) {
        Self->_result.TransportStatus = Status;
    }
    return Status;
}

EFI_STATUS TCGOpalMigrate::_MethodResult(IN TCG_RESULT Result, IN UINT8 MethodStatus) {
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

EFI_STATUS TCGOpalMigrate::_StartUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize) {
    _result = TCG_OPAL_MIGRATE_RESULT{ TcgResultFailure, 0xFF, TcgResultSuccess, EFI_SUCCESS };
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
    // Write=TRUE is mandatory in Opal; FALSE is optional. One auth attempt only.
    TCG_RESULT Result = OpalStartSession(
        &_session, OPAL_UID_LOCKING_SP, TRUE, PinSize, Pin,
        OPAL_LOCKING_SP_USER1_AUTHORITY, &MethodStatus
    );
    return _MethodResult(Result, MethodStatus);
}

EFI_STATUS TCGOpalMigrate::_EndSession(IN EFI_STATUS Status) {
    _result.EndResult = OpalEndSession(&_session);
    if (!EFI_ERROR(Status) && _result.EndResult != TcgResultSuccess) {
        return EFI_ERROR(_result.TransportStatus) ? _result.TransportStatus : EFI_DEVICE_ERROR;
    }
    return Status;
}

EFI_STATUS TCGOpalMigrate::UnlockUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize) {
    EFI_STATUS Status = _StartUser1(Pin, PinSize);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    UINT8 MethodStatus = 0xFF;
    TCG_RESULT Result = OpalUpdateGlobalLockingRange(&_session, FALSE, FALSE, &MethodStatus);
    return _EndSession(_MethodResult(Result, MethodStatus));
}

// Send once. Receive polling handles only "not ready yet" packets; never replay
// the Set request, reauthenticate, or choose a different authority.
TCG_RESULT TCGOpalMigrate::_Exchange(IN OUT UINT8 Buffer[512], IN UINT32 SendSize) {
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

TCG_RESULT TCGOpalMigrate::_SetMbrDone(VOID) {
    UINT8 Buffer[512] = {};
    UINT32 SendSize;
    TCG_CREATE_STRUCT Create;
    // Exact tested PoC token sequence: MBRControl UID, Set Values, Done column 2.
    ERROR_CHECK(TcgInitTcgCreateStruct(&Create, Buffer, sizeof(Buffer)));
    ERROR_CHECK(TcgStartComPacket(&Create, _base_com_id, _session.ComIdExtension));
    ERROR_CHECK(TcgStartPacket(&Create, _session.TperSessionId, _session.HostSessionId, 0, 0, 0));
    ERROR_CHECK(TcgStartSubPacket(&Create, 0));
    ERROR_CHECK(TcgStartMethodCall(&Create, TCG_TO_UID(0, 0, 8, 3, 0, 0, 0, 1), TCG_UID_METHOD_SET));
    ERROR_CHECK(TcgStartParameters(&Create));
    ERROR_CHECK(TcgAddStartName(&Create));
    ERROR_CHECK(TcgAddUINT8(&Create, 1)); // Values
    ERROR_CHECK(TcgAddStartList(&Create));
    ERROR_CHECK(TcgAddStartName(&Create));
    ERROR_CHECK(TcgAddUINT8(&Create, 2)); // Done only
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
    _Wipe(Buffer, sizeof(Buffer));
    return Result;
}

EFI_STATUS TCGOpalMigrate::MbrDoneUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize) {
    EFI_STATUS Status = _StartUser1(Pin, PinSize);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    _result.MethodStatus = 0xFF;
    TCG_RESULT Result = _SetMbrDone();
    return _EndSession(_MethodResult(Result, _result.MethodStatus));
}
