/** @file
  PCR 策略封存对象的内存结构、校验及 TPMSEAL1 v1 记录编解码。
  持久化字段偏移、长度和校验规则见本目录 DESIGN.md 第 7 节。
  不访问 TPM，不分配内存。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef TPM_BLOB_H_
#define TPM_BLOB_H_

extern "C" {
#include <Uefi.h>
}

#define TPM_SHA256_PCR_MASK_ALL 0x00FFFFFFU
#define TPM_SEALED_RECORD_MAX 2200
#define TPM_SEALED_HEADER_SIZE 40
#define TPM_SEALED_RECORD_VERSION 1
#define TPM_SEALED_POLICY_ONLY BIT0
#define TPM_SEALED_OBJECT_ATTRIBUTES (BIT1 | BIT4) // fixedTPM、fixedParent，不设置 userWithAuth

struct TPM_SEALED_BLOB {
    UINT32 Sha256PcrMask;
    UINT16 NameSize;
    UINT16 PublicSize;
    UINT16 PrivateSize;
    // 各字段包含 TPM2B 的两字节长度前缀；持久化时使用 TPMBlob::Encode()。
    UINT8 ParentName[68];
    UINT8 Public[1024];
    UINT8 Private[1024];
};

class TPMBlob {
  public:
    // 检查长度、PCR 选择、TPM2B 前缀和仅限 PCR 策略的对象模板。
    // 不验证对象的密码学真实性，也不访问 TPM。
    static BOOLEAN IsValid(IN CONST TPM_SEALED_BLOB *Blob);
    // Size 输入容量，输出实际或所需长度；Data=NULL 可查询所需容量。
    static EFI_STATUS Encode(IN CONST TPM_SEALED_BLOB *Blob, OUT UINT8 *Data, IN OUT UINTN *Size);
    // 仅接受 TPMSEAL1 v1；失败时清零可写的 Blob。
    static EFI_STATUS Decode(IN CONST UINT8 *Data, IN UINTN Size, OUT TPM_SEALED_BLOB *Blob);
};

#endif
