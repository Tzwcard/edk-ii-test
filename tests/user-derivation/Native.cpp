// ASan/UBSan：实际 NVME_IDENTITY ABI、二进制 secret 和输出边界。
#include "../../MyPkg/Application/SealSecret-DoNotShipToUEFI/UserSecret.h"
#include "../../MyPkg/Application/DataProcess/UserPassword.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>

// 编译真实应用适配器；流程及入口服务使用无设备 mock。
#define UefiMain FactoryUefiMain
#include "../../MyPkg/Application/SealSecret-DoNotShipToUEFI/SealSecret.cpp"
#undef UefiMain
#define UefiMain UnlockerUefiMain
#include "../../MyPkg/Application/Unlocker/Unlocker.cpp"
#undef UefiMain

static SEAL_SECRET_GENERATOR Generator;
static UNLOCK_PASSWORD_DERIVER Deriver;
EFI_STATUS RunSealSecret(
    CONST BOOT_SECURITY_CONFIG &, CONST BOOT_SECURITY_SERVICES &,
    SEAL_SECRET_GENERATOR Callback, BOOT_SECURITY_RESULT *) {
    Generator = Callback;
    return EFI_SUCCESS;
}
EFI_STATUS RunUnlocker(
    CONST BOOT_SECURITY_CONFIG &, CONST BOOT_SECURITY_SERVICES &,
    UNLOCK_PASSWORD_DERIVER Callback, BOOT_SECURITY_RESULT *) {
    Deriver = Callback;
    return EFI_SUCCESS;
}
BOOT_SECURITY_CONFIG GetBootSecurityConfig() { return {}; }
EFI_STATUS BootSecurityEntry(BOOT_SECURITY_RUN, CONST BOOT_SECURITY_CONFIG &) {
    return EFI_UNSUPPORTED;
}

extern "C" void HostReset(unsigned);
extern "C" void HostIdentityFromFields(CONST UINT8 *, CONST UINT8 *, NVME_IDENTITY *);

int main() {
    const UINT8 ExpectedPassword[32] = {
        0x72, 0xfa, 0xd7, 0xaa, 0x42, 0x05, 0xb3, 0x6a,
        0x0a, 0xf7, 0xca, 0x45, 0x1a, 0x8c, 0x99, 0xc7,
        0xb5, 0x58, 0xe0, 0x7c, 0xeb, 0xea, 0x03, 0x0d,
        0x18, 0x90, 0xdc, 0x5a, 0x01, 0xd3, 0xbf, 0x6d
    };
    struct {
        UINT8 Prefix;
        UINT8 Output[32];
        UINT8 Suffix;
    } Guard = {0x55, {}, 0xAA};
    UINT8 RawModel[40], RawSerial[20], Secret[32] = {};
    memset(RawModel, ' ', sizeof(RawModel)); memcpy(RawModel, "Model", 5);
    memset(RawSerial, ' ', sizeof(RawSerial)); memcpy(RawSerial, "123456", 6);
    NVME_IDENTITY Identity = {};
    HostIdentityFromFields(RawModel, RawSerial, &Identity);
    HostReset(0);
    assert(Gen_UserSecret(&Identity, Secret) == EFI_SUCCESS);
    assert(Gen_UserPassword(Secret, &Identity, Guard.Output) == EFI_SUCCESS);
    assert(memcmp(Guard.Output, ExpectedPassword, 32) == 0);
    assert(Guard.Prefix == 0x55 && Guard.Suffix == 0xAA);
    assert(Gen_UserPassword(Secret, &Identity, Secret) == EFI_SUCCESS);
    assert(memcmp(Secret, ExpectedPassword, 32) == 0);
    NVME_IDENTITY Invalid = Identity;
    memset(Invalid.Model, 'M', sizeof(Invalid.Model));
    assert(Gen_UserSecret(&Invalid, Guard.Output) == EFI_INVALID_PARAMETER);
    Invalid = Identity; memset(Invalid.Serial, 'S', sizeof(Invalid.Serial));
    assert(Gen_UserPassword(Secret, &Invalid, Guard.Output) == EFI_INVALID_PARAMETER);
    assert(Gen_UserPassword(NULL, &Identity, Guard.Output) == EFI_INVALID_PARAMETER);
    assert(Gen_UserSecret(NULL, Guard.Output) == EFI_INVALID_PARAMETER);
    for (UINTN Length = 1; Length <= 40; Length++) {
        Identity = {};
        memset(Identity.Model, 'M', Length); memcpy(Identity.Serial, "123456", 7);
        assert(Gen_UserSecret(&Identity, Guard.Output) == EFI_SUCCESS);
    }
    HostIdentityFromFields(RawModel, RawSerial, &Identity);
    HostReset(0);
    assert(RunFactory({}, {}, NULL) == EFI_SUCCESS && Generator != NULL);
    assert(RunBootUnlock({}, {}, NULL) == EFI_SUCCESS && Deriver != NULL);
    UINT8 FactorySecret[128] = {};
    UINTN Size = sizeof(FactorySecret);
    assert(Generator(&Identity, FactorySecret, &Size) == EFI_SUCCESS && Size == 32);
    for (UINTN Index = 32; Index < sizeof(FactorySecret); Index++) {
        assert(FactorySecret[Index] == 0);
    }
    for (BOOT_DISK_SECURITY Protocol : {BOOT_DISK_SECURITY::Ata, BOOT_DISK_SECURITY::TcgSsc}) {
        Size = sizeof(Guard.Output);
        assert(Deriver(FactorySecret, 32, &Identity, Protocol, Guard.Output, &Size) == EFI_SUCCESS);
        assert(Size == 32 && memcmp(Guard.Output, ExpectedPassword, 32) == 0);
    }
    Size = 31;
    assert(Generator(&Identity, Guard.Output, &Size) == EFI_BUFFER_TOO_SMALL && Size == 0);
    Size = 31;
    assert(Deriver(FactorySecret, 32, &Identity, BOOT_DISK_SECURITY::Ata,
                   Guard.Output, &Size) == EFI_BUFFER_TOO_SMALL && Size == 0);
    for (UINTN BadSize : {UINTN(0), UINTN(31), UINTN(33)}) {
        Size = 32;
        assert(Deriver(FactorySecret, BadSize, &Identity, BOOT_DISK_SECURITY::Ata,
                       Guard.Output, &Size) == EFI_INVALID_PARAMETER && Size == 0);
    }
    Size = 32;
    assert(Deriver(FactorySecret, 32, &Identity, BOOT_DISK_SECURITY::Unspecified,
                   Guard.Output, &Size) == EFI_INVALID_PARAMETER && Size == 0);
    assert(Generator(&Identity, Guard.Output, NULL) == EFI_INVALID_PARAMETER);
    assert(Deriver(FactorySecret, 32, &Identity, BOOT_DISK_SECURITY::Ata,
                   Guard.Output, NULL) == EFI_INVALID_PARAMETER);
    for (unsigned Failure = 2; Failure <= 3; Failure++) {
        HostReset(Failure);
        Size = 32;
        EFI_STATUS Status = Failure == 2
            ? Generator(&Identity, Guard.Output, &Size)
            : Deriver(FactorySecret, 32, &Identity, BOOT_DISK_SECURITY::Ata, Guard.Output, &Size);
        assert(Status == EFI_DEVICE_ERROR && Size == 0);
        for (UINT8 Byte : Guard.Output) { assert(Byte == 0); }
    }
    assert(Guard.Prefix == 0x55 && Guard.Suffix == 0xAA);
    puts("PASS: real SealSecret/Unlocker callback wiring, 32-byte vectors, capacity and failure checks.");
    HostReset(0);
    for (unsigned Failure = 2; Failure <= 3; Failure++) {
        HostReset(Failure);
        memset(Guard.Output, 0xCC, sizeof(Guard.Output));
        EFI_STATUS Status = Failure == 3
            ? Gen_UserPassword(Secret, &Identity, Guard.Output)
            : Gen_UserSecret(&Identity, Guard.Output);
        assert(Status == EFI_DEVICE_ERROR);
        for (UINT8 Byte : Guard.Output) { assert(Byte == 0); }
        assert(Guard.Prefix == 0x55 && Guard.Suffix == 0xAA);
    }
    puts("PASS: ASan/UBSan NVME_IDENTITY ABI, binary secret, field bounds and failure cleanup.");
    return 0;
}
