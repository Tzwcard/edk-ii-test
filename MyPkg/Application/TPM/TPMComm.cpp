/** @file
  * https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf
**/
extern "C" {
#include <Uefi.h>
#include <Protocol/Tcg2Protocol.h>
#include <IndustryStandard/Tpm20.h>
#include <Library/BaseMemoryLib.h>
#include "Library/DebugLib.h"
#include <Library/UefiBootServicesTableLib.h>
}

#include "TPMComm.h"
#include "../Util/DebugPrint.h"
#include "../Util/ValueAccess.h"

TCG2TPMProto::TCG2TPMProto() {
    _ClearCommBody();
}

TCG2TPMProto::~TCG2TPMProto() {
    ;
}

VOID TCG2TPMProto::_ClearCommBody(VOID) {
    ZeroMem(&_comm_body, sizeof (_comm_body));

    _comm_body.SizeSend     = sizeof (_comm_body.Send);
    _comm_body.SizeResp     = sizeof (_comm_body.Resp);
    _comm_body.IsAuthPolicy = FALSE;
}

/* mem read write */
VOID TCG2TPMProto::_WipeData(IN OUT VOID *Buffer, IN UINTN Size) {
    // TODO: Why use this insted of ZeroMem ()?
    volatile UINT8 *Byte = (volatile UINT8 *)Buffer;

    if (!Byte) return;

    while (Size-- != 0) {
        *Byte++ = 0;
    }
}

BOOLEAN TCG2TPMProto::_SendAddU16BE(IN UINT16 Value) {
    UINT8 U16Value[sizeof (UINT16)] = {0};
    PutBe16(U16Value, Value);
    return _SendAddBytes(U16Value, sizeof (UINT16));
}

BOOLEAN TCG2TPMProto::_SendAddU32BE(IN UINT32 Value) {
    UINT8 U32Value[sizeof (UINT32)] = {0};
    PutBe32(U32Value, Value);
    return _SendAddBytes(U32Value, sizeof (UINT32));
}

BOOLEAN TCG2TPMProto::_SendAddBytes(IN CONST VOID *Data, IN UINTN Size) {
    if (_comm_body.PosSend + Size > _comm_body.SizeSend) return FALSE;
    if (!Data) return FALSE;
    if (Size) {
        CopyMem(_comm_body.Send + _comm_body.PosSend, Data, Size);
        _comm_body.PosSend += Size;
    }
    return TRUE;
}

BOOLEAN TCG2TPMProto::_BeginCommand(IN UINT32 CommandCode, IN BOOLEAN HasAuth) {
    _WipeData(_comm_body.Send, sizeof (_comm_body.Send));
    _WipeData(_comm_body.Resp, sizeof (_comm_body.Resp));
    _comm_body.PosSend = 0;

    // > TPM2_COMMAND_HEADER, [ST, Size, CommandCode]

    return _SendAddU16BE(HasAuth ? TPM_ST_SESSIONS : TPM_ST_NO_SESSIONS) &&
           _SendAddU32BE(0) &&
           _SendAddU32BE(CommandCode);
}

EFI_STATUS TCG2TPMProto::_SubmitCommand(IN BOOLEAN HasAuth) {
    EFI_STATUS  Status = EFI_SUCCESS;
    UINTN      Attempt = 0;

    // Response data
    TPM_RC          Rc = 0;
    UINT32     RecvLen = 0;

    EFI_TCG2_PROTOCOL *Tcg2;

    if ((_comm_body.PosSend < sizeof (TPM2_COMMAND_HEADER)) || (_comm_body.PosSend > _comm_body.SizeSend)) {
        LOG_E("Invalid tcg2 command buffer size.\r\n");
        return EFI_BAD_BUFFER_SIZE;
    }

    // Complete command header
    PutBe32(_comm_body.Send + sizeof (TPM_ST), _comm_body.PosSend);

    // Send command
    // ASK: why we need 50 attempts?
    for (Attempt = 0; Attempt < 50; Attempt++) {
        _WipeData(_comm_body.Resp, _comm_body.SizeResp);
        Rc = MAX_UINT32;

        Status = Tcg2->SubmitCommand(
            Tcg2,
            _comm_body.PosSend, _comm_body.Send,
            _comm_body.SizeResp, _comm_body.Resp
        );

        if (EFI_ERROR (Status) || Status != EFI_SUCCESS) {
#if 0
            // might this banging every attempts?
            LOG_E("Failed to submit tcg2 command %08x, code %08x\r\n",
                GetBe32(_comm_body.Send + sizeof (TPM_ST) + sizeof (UINT32)),
                Status
            );
#endif
            return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
        }

        // Check response header
        RecvLen = GetBe32(_comm_body.Resp + sizeof (TPM_ST));
        if (RecvLen < sizeof (TPM2_RESPONSE_HEADER) || (RecvLen > _comm_body.SizeResp)) {
#if 0
            // might this also banging every attempts?
            LOG_E("Invalid tcg2 response buffer size.\r\n");
#endif
            return EFI_COMPROMISED_DATA;
        }
        Rc = GetBe32(_comm_body.Resp + sizeof (TPM_ST) + sizeof (UINT32));
        if ((Rc != TPM_RC_RETRY) && (Rc != TPM_RC_YIELDED) && (Rc != TPM_RC_TESTING)) {
            break;
        }
        if (Attempt + 1 == 50) { return EFI_NOT_READY; }
        Status = gBS->Stall (100000);
        if (EFI_ERROR (Status)) { return Status; }
    }
    if (Rc != TPM_RC_SUCCESS) {
        return EFI_DEVICE_ERROR;
    }
    if (GetBe16 (_comm_body.Resp) != (HasAuth ? TPM_ST_SESSIONS : TPM_ST_NO_SESSIONS)) {
        return EFI_COMPROMISED_DATA;
    }
    Header = (TPM_RESPONSE_READER){ _comm_body.Resp, Length, TPM_HEADER_SIZE };
    if (Handle != NULL) {
        if (!TPMProtoReadNextU32BE (&Header, Handle)) {
        return EFI_COMPROMISED_DATA;
        }
        if ((*Handle & 0xFF000000U) !=
            (TPMProtoReadU32BE (Tpm->Command + 6) == TPM_CC_StartAuthSession ? 0x03000000U : 0x80000000U)) {
        *Handle = 0;
        return EFI_COMPROMISED_DATA;
        }
    }
    if (HasAuthorization) {
        if (!TPMProtoReadNextU32BE (&Header, &ParamSize) || (ParamSize > Length - Header.Offset)) {
        return EFI_COMPROMISED_DATA;
        }
        *Parameters = (TPM_RESPONSE_READER){ _comm_body.Resp + Header.Offset, ParamSize, 0 };
        Auth = (TPM_RESPONSE_READER){ _comm_body.Resp + Header.Offset + ParamSize, Length - Header.Offset - ParamSize, 0 };
        // One response authorization. Plain policy sessions have a SHA256 nonce
        // but no HMAC; password sessions have neither. No encrypted parameters.
        if (!TPMProtoReadTpm2B (&Auth, NULL, 0, &NonceSize) ||
            (NonceSize != (PolicyAuthorization ? TPM_SHA256_SIZE + 2 : 2))) {
        return EFI_COMPROMISED_DATA;
        }
        if (!TPMProtoReadBytes (&Auth, 1, &Flags) || ((*Flags & ~1U) != 0) ||
            !TPMProtoReadTpm2B (&Auth, NULL, 0, NULL) ||
            (Auth.Offset != (UINTN)NonceSize + 3) || (Auth.Offset != Auth.Length))
        {
        return EFI_COMPROMISED_DATA;
        }
    } else {
        *Parameters = (TPM_RESPONSE_READER){ _comm_body.Resp + Header.Offset, Length - Header.Offset, 0 };
    }

    return EFI_SUCCESS;
}
