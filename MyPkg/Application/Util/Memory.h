/** @file
**/

#ifndef UTIL_MEMORY_H_
#define UTIL_MEMORY_H_

#include <Base.h>

typedef struct {
  UINT8 *Data;
  UINTN Size;
  UINTN Capacity;
} MEMORY_BUFFER;

#endif // UTIL_MEMORY_H_