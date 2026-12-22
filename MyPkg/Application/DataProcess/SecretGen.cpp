/** @file
**/

extern "C" {
#include <Uefi.h>
#include <Library/BaseCryptLib.h>
#include <Library/DebugLib.h>
}

#include "SecretGen.h"
#include "../Util/DebugPrint.h"

STATIC CONST UINT8 _Salt[] = {
    0xfd, 0xd1, 0x43, 0x0a, 0xd7, 0x34, 0x19, 0xbc,
    0x44, 0x52, 0x6d, 0x23, 0xa6, 0xe8, 0x8f, 0xd4,
    0x49, 0x54, 0x74, 0x9f, 0xc6, 0xa3, 0x44, 0x07,
    0x9d, 0xd9, 0xc5, 0xb0, 0x5c, 0x0b, 0xe7, 0x07
};
STATIC CONST UINTN _SaltSplit = 12;
STATIC_ASSERT (sizeof (_Salt) > _SaltSplit, "_SaltSplit should be less than size of _Salt");
STATIC_ASSERT (sizeof (_Salt) != 0, "_SaltSplit should be not empty");

// This key below should NOT be published anywhere else
STATIC CONST UINT8 _HMACKey[] = "PerOpERo-PunchOS-UserPSK-(u95<'k\\!4/+PybMT}";

STATIC
BOOLEAN
CalculateSecret(
    OUT UINT8 Secret[SHA256_DIGEST_SIZE],
    IN CONST CHAR8 DeviceModel[40],
    IN CONST CHAR8 DeviceSerial[20],
    IN CONST UINT8 *Key,
    IN INTN SizeKey
)
{
  BOOLEAN Result = FALSE;
  VOID  *Context = NULL;

  Context = HmacSha256New ();
  if (Context == NULL) { 
    DEBUG ((DEBUG_ERROR, "Failed to create HMACSHA256 contenxt.\r\n"));
    return Result;
  }

  Result = HmacSha256SetKey (Context, Key, SizeKey) &&
           HmacSha256Update (Context, DeviceModel, 40) &&
           HmacSha256Update (Context, _Salt, _SaltSplit) &&
           HmacSha256Update (Context, DeviceSerial, 20) &&
           HmacSha256Update (Context, _Salt + _SaltSplit, sizeof (_Salt) - _SaltSplit) &&
           HmacSha256Final  (Context, Secret);

  HmacSha256Free (Context);

  return Result;
}

EFI_STATUS
GenerateSecret(
  OUT UINT8 Secret[PSK_SIZE],
  IN CONST NVME_DRIVE_INFO *DriveInfo
)
{
  EFI_STATUS                     Status = EFI_SUCCESS;
  BOOLEAN                        Result = FALSE;
  UINT8  HashResult[SHA256_DIGEST_SIZE] = { 0 };

  // Currently just use simple Hmac-Sha256 to make psk
  // No any check, no data limiter, no nothing
  Result = CalculateSecret (
    HashResult, DriveInfo->Model, DriveInfo->Serial,
    _HMACKey, sizeof (_HMACKey) - 1
  );

  if (!Result) {
    LOG_E("Failed to create initial secret.\r\n");
    return EFI_ABORTED;
  }

  return Status;
}

STATIC_ASSERT (SHA256_DIGEST_SIZE == PSK_SIZE, "PSK size is not equal to buffer size");
