// 主机测试适配：使用系统 OpenSSL 头文件，编译原始 EDK II 包装实现。
#pragma once
#include <Base.h>
#include <Library/BaseCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <limits.h>
#include <openssl/evp.h>
