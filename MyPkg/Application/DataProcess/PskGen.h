/** @file
**/
#ifndef DATA_PROC_PRESHARE_KEY_GENERATOR_H_
#define DATA_PROC_PRESHARE_KEY_GENERATOR_H_

#include "../Util/Memory.h"
#include "../NVMe/InfoFetch.h"

#define PSK_SIZE 32

EFI_STATUS
GeneratePSK(
  OUT UINT8 PresharedKey[PSK_SIZE],
  IN CONST NVME_DRIVE_INFO *DriveInfo
);

#endif