/** @file
**/
#ifndef TPM_COMM_H_
#define TPM_COMM_H_

#include <Uefi.h>
#include <Library/BaseMemoryLib.h>

typedef struct {
  UINTN PosSend;
  UINTN SizeSend;
  UINTN SizeResp;

  UINT8 Send[4096];
  UINT8 Resp[4096];

  BOOLEAN IsAuthPolicy;

} TPM_COMM_BODY;

class TCG2TPMProto {
public:
    TCG2TPMProto();
    ~TCG2TPMProto();



private:
    TPM_COMM_BODY _comm_body;

    VOID _ClearCommBody(VOID);
    VOID _WipeData(IN OUT VOID *Buffer, IN UINTN Size);

    BOOLEAN _SendAddU16BE(IN UINT16 Value);
    BOOLEAN _SendAddU32BE(IN UINT32 Value);
    BOOLEAN _SendAddBytes(IN CONST VOID *Data, IN UINTN Size);

    BOOLEAN _BeginCommand(IN UINT32 CommandCode, IN BOOLEAN HasAuth);
    EFI_STATUS _SubmitCommand(IN BOOLEAN HasAuth);
};

#endif // TPM_COMM_H_