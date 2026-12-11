/** @file
  调试日志宏；RELEASE 构建不输出日志，也不求值日志参数。
**/

#ifndef UTIL_DEBUG_PRINT_MARCO_H_
#define UTIL_DEBUG_PRINT_MARCO_H_

#ifdef __cplusplus
extern "C" {
#endif
#include <Base.h>
#include <Library/DebugLib.h>
#ifdef __cplusplus
}
#endif

#ifndef MDEPKG_NDEBUG
#define LOG_I(...) DEBUG ((DEBUG_INFO, __VA_ARGS__))
#define LOG_W(...) DEBUG ((DEBUG_WARN, __VA_ARGS__))
#define LOG_E(...) DEBUG ((DEBUG_ERROR, __VA_ARGS__))
#define LOG_V(...) DEBUG ((DEBUG_VERBOSE, __VA_ARGS__))
#else
#define LOG_I(...) ((VOID)0)
#define LOG_W(...) ((VOID)0)
#define LOG_E(...) ((VOID)0)
#define LOG_V(...) ((VOID)0)
#endif

#endif
