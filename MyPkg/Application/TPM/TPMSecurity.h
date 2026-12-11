/** @file
  按显式 SHA256 PCR 选择执行仅限 PCR 策略的 Seal/Unseal，并提供读取和扩展接口。
  不回退到密码认证、不自动扩展、不重新封存、不复位、不创建持久句柄。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef TPM_SECURITY_H_
#define TPM_SECURITY_H_

#include "TPMCommand.h"
#include "TPMBlob.h"

#define TPM_SECRET_MAX 128

struct TPM_SHA256_SELECTION {
    UINT32 Sha256Mask; // PCR0..23 的非空选择位图

    static TPM_SHA256_SELECTION Single(IN UINT32 Index) {
        return TPM_SHA256_SELECTION{Index < TPM_PCR_COUNT ? (1U << Index) : 0U};
    }
};

// 通过私有继承复用有边界检查的命令组包和响应解析，不需要虚调用或堆分配。
class TPMSecurity : private TPMCommand {
  public:
    TPMSecurity() = default;
    ~TPMSecurity() = default;
    TPMSecurity(const TPMSecurity &) = delete;
    TPMSecurity &operator=(const TPMSecurity &) = delete;
    using TPMCommand::ExtendPcr;
    using TPMCommand::MeasureAndExtend;
    using TPMCommand::ReadPcr;

    // 本次调用借用协议和缓冲区；在 ExitBootServices 前串行调用。
    // Owner 和存储父对象的授权值必须为空。
    // Seal 绑定所选全部 PCR 当前的 SHA256 状态。
    EFI_STATUS Seal(
        IN EFI_TCG2_PROTOCOL *Tcg2,
        IN CONST UINT8 *Secret,
        IN UINTN SecretSize,
        IN TPM_SHA256_SELECTION Selection,
        OUT TPM_SEALED_BLOB *Blob,
        OUT UINT32 *TpmRc);
    // Selection 须与 Blob.Sha256PcrMask 完全一致，在 TPM I/O 前检查。
    // SecretSize 输入容量，输出实际或所需长度；失败时清零输出缓冲区。
    EFI_STATUS Unseal(
        IN EFI_TCG2_PROTOCOL *Tcg2,
        IN CONST TPM_SEALED_BLOB *Blob,
        IN TPM_SHA256_SELECTION Selection,
        OUT UINT8 *Secret,
        IN OUT UINTN *SecretSize,
        OUT UINT32 *TpmRc);

  private:
    static BOOLEAN _SelectionIsValid(IN UINT32 Mask);
    BOOLEAN _SendStorageParentPublic();
    EFI_STATUS _CreateStoragePrimary(OUT UINT32 *Handle, OUT UINT8 *Name, OUT UINT16 *NameSize);
    EFI_STATUS _FlushContext(IN UINT32 Handle);
    EFI_STATUS _GetSessionNonce(OUT UINT8 NonceCaller[32]);
    EFI_STATUS _StartPolicySession(
        IN UINT8 SessionType, IN CONST UINT8 NonceCaller[32], OUT UINT32 *SessionHandle);
    EFI_STATUS _PolicyCurrentPcrs(IN UINT32 SessionHandle, IN UINT32 Mask);
    EFI_STATUS _PolicyAllowUnseal(IN UINT32 SessionHandle);
    EFI_STATUS _PolicyReadDigest(IN UINT32 SessionHandle, OUT UINT8 PolicyDigest[32]);
    EFI_STATUS _BuildPcrPolicy(
        IN UINT8 SessionType,
        IN UINT32 Mask,
        OUT UINT32 *SessionHandle,
        OUT UINT8 PolicyDigest[32]);
    EFI_STATUS _CreateSealedData(
        IN UINT32 ParentHandle,
        IN CONST UINT8 *Secret,
        IN UINTN SecretSize,
        IN CONST UINT8 PolicyDigest[32],
        IN OUT TPM_SEALED_BLOB *Blob);
    EFI_STATUS _LoadSealedData(
        IN UINT32 ParentHandle, IN CONST TPM_SEALED_BLOB *Blob, OUT UINT32 *ObjectHandle);
    EFI_STATUS _UnsealData(
        IN UINT32 ObjectHandle,
        IN UINT32 PolicySession,
        OUT UINT8 *Secret,
        IN UINTN Capacity,
        OUT UINTN *SecretSize);
};

#endif
