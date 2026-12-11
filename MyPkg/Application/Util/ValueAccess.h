/** @file
**/

#ifndef UTIL_VALUE_ACCESS_H_
#define UTIL_VALUE_ACCESS_H_

#include <Base.h>

// 借用只读缓冲区；Length 为解析区域长度，Offset 为下次读取位置。
struct VALUE_READER {
  CONST UINT8 *Data;
  UINTN Length;
  UINTN Offset;
};

// 成功后推进 Offset；失败时不改变游标和输出。
// Data 可为 NULL，表示仅跳过指定字节；返回指针借用原缓冲区。
BOOLEAN ReadBytes(IN OUT VALUE_READER *Reader, IN UINTN Size, OUT CONST UINT8 **Data);
BOOLEAN ReadBe16(IN OUT VALUE_READER *Reader, OUT UINT16 *Value);
BOOLEAN ReadBe32(IN OUT VALUE_READER *Reader, OUT UINT32 *Value);

UINT16 GetLe16 (IN CONST UINT8 *Data);
UINT16 GetBe16 (IN CONST UINT8 *Data);

VOID PutLe16(OUT UINT8 *Data, IN UINT16);
VOID PutBe16(OUT UINT8 *Data, IN UINT16);

UINT32 GetLe32 (IN CONST UINT8 *Data);
UINT32 GetBe32 (IN CONST UINT8 *Data);

VOID PutLe32(OUT UINT8 *Data, IN UINT32);
VOID PutBe32(OUT UINT8 *Data, IN UINT32);

/**
  This for reading Model/Serial/Firmware text that appended with space
  Read until the end, then from the end trim spaces
 */
VOID GetText (OUT CHAR8 *Output, IN CONST UINT8 *Data, IN UINTN Length);

#endif // UTIL_VALUE_ACCESS_H_
