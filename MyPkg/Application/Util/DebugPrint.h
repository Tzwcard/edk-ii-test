/** @file
**/

#ifndef UTIL_DEBUG_PRINT_MARCO_H_
#define UTIL_DEBUG_PRINT_MARCO_H_

#define LOG_I(...) DEBUG ((DEBUG_INFO, __VA_ARGS__))
#define LOG_W(...) DEBUG ((DEBUG_WARN, __VA_ARGS__))
#define LOG_E(...) DEBUG ((DEBUG_ERROR, __VA_ARGS__))
#define LOG_V(...) DEBUG ((DEBUG_VERBOSE, __VA_ARGS__))

#endif