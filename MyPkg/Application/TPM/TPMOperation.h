/** @file
**/
#ifndef TPM_OPERATION_H_
#define TPM_OPERATION_H_

#include <Uefi.h>
#include "../Util/Memory.h"

typedef struct {
  UINT32 Pcr;
  UINT16 NameSize;
  UINT16 PublicSize;
  UINT16 PrivateSize;
  UINT8  ParentName[68];
  UINT8  Public[1024];
  UINT8  Private[1024];
} TPM_OPERATION_BLOB;

#endif // TPM_OPERATION_H_
