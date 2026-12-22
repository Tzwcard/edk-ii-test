/** @file
  NVMe 安全协议发现、Opal/Pyrite 及 ATA EF 操作。
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#include "NVMeSecurity.h"
#include "../Util/ValueAccess.h"
extern "C" {
#include <Library/BaseMemoryLib.h>
}

#include "../Util/DebugPrint.h"

#define NVME_TCG_DISCOVERY_SEEN_TPER       BIT0
#define NVME_TCG_DISCOVERY_SEEN_LOCKING    BIT1
#define NVME_TCG_DISCOVERY_SEEN_OPAL_V1    BIT2
#define NVME_TCG_DISCOVERY_SEEN_OPAL_V2    BIT3
#define NVME_TCG_DISCOVERY_SEEN_PYRITE_V1  BIT4
#define NVME_TCG_DISCOVERY_SEEN_PYRITE_V2  BIT5
#define NVME_TCG_DISCOVERY_REQUIRED_FEATURES \
    (NVME_TCG_DISCOVERY_SEEN_TPER | NVME_TCG_DISCOVERY_SEEN_LOCKING)

#define ATA_SECURITY_GET_STATUS       0
#define ATA_SECURITY_SET_PASSWORD     1
#define ATA_SECURITY_UNLOCK           2
#define ATA_SECURITY_ERASE_PREPARE    3
#define ATA_SECURITY_ERASE_UNIT       4
#define ATA_SECURITY_FREEZE_LOCK      5
#define ATA_SECURITY_DISABLE_PASSWORD 6

namespace {
constexpr UINT32 DiscoveryCapacity = 4096;

EFI_STATUS ParseDiscovery(
    CONST UINT8 *Buffer, UINT32 Size, NVME_TCG_DISCOVERY *Discovery
) {
    if (Size < sizeof(TCG_LEVEL0_DISCOVERY_HEADER)) {
        return EFI_COMPROMISED_DATA;
    }
    UINT32 Payload = GetBe32(Buffer);
    if (Payload < sizeof(TCG_LEVEL0_DISCOVERY_HEADER) - 4) {
        return EFI_COMPROMISED_DATA;
    }
    if (Payload > DiscoveryCapacity - 4) {
        return EFI_BUFFER_TOO_SMALL; // 接口有容量上限，不接受截断数据
    }
    if (Payload > Size - 4) {
        return EFI_COMPROMISED_DATA;
    }

    // 参照 https://medias.cdn.trustedcomputinggroup.org/production/TCG_Storage_Opal_SSC_v2_30_pub_f4e29a2c4b.pdf
    // 以及 https://medias.cdn.trustedcomputinggroup.org/production/TCG_Storage_Pyrite_SSC_v2p01_r1p00_pub_9fc9af0075.pdf
    // 章节 3.1.1
    UINT32 End = Payload + 4;
    NVME_TCG_DISCOVERY Parsed = {};
    UINT8 Seen = 0;
    BOOLEAN Sync = FALSE;
    UINTN BestPriority = 0;
    for (UINT32 Offset = sizeof(TCG_LEVEL0_DISCOVERY_HEADER); Offset < End;) {
        if (End - Offset < 4) {
            return EFI_COMPROMISED_DATA;
        }
        CONST UINT8 *Feature = Buffer + Offset;
        UINT16 Code = GetBe16(Feature);
        UINT32 Length = Feature[3];
        if (Length > End - Offset - 4) {
            return EFI_COMPROMISED_DATA;
        }
        UINT8 SeenBit = 0;
        UINTN Priority = 0;
        NVME_TCG_SSC_KIND Kind = NVME_TCG_SSC_KIND::None;
        switch (Code) {
        case TCG_FEATURE_TPER: {
            SeenBit = NVME_TCG_DISCOVERY_SEEN_TPER;
            if (Length < sizeof(TCG_TPER_FEATURE_DESCRIPTOR) - 4) {
                return EFI_COMPROMISED_DATA;
            }
            Sync = (Feature[4] & BIT0) != 0;
            break;
        }
        case TCG_FEATURE_LOCKING: {
            // 当前锁定状态
            SeenBit = NVME_TCG_DISCOVERY_SEEN_LOCKING;
            if (Length < sizeof(TCG_LOCKING_FEATURE_DESCRIPTOR) - 4) {
                return EFI_COMPROMISED_DATA;
            }
            Parsed.LockingFeature.LockingSupported   = (Feature[4] & BIT0) != 0;
            Parsed.LockingFeature.LockingEnabled     = (Feature[4] & BIT1) != 0;
            Parsed.LockingFeature.Locked             = (Feature[4] & BIT2) != 0;
            Parsed.LockingFeature.MediaEncryption    = (Feature[4] & BIT3) != 0;
            Parsed.LockingFeature.MbrEnabled         = (Feature[4] & BIT4) != 0;
            Parsed.LockingFeature.MbrDone            = (Feature[4] & BIT5) != 0;
            Parsed.LockingFeature.MbrShadowSupported = (Feature[4] & BIT6) == 0;

            LOG_I("Level 0 Discovery: Features: [%d] '%a'\r\n", Parsed.LockingFeature.LockingSupported,    "Locking Supported");
            LOG_I("Level 0 Discovery: Features: [%d] '%a'\r\n", Parsed.LockingFeature.LockingEnabled,      "Locking Enabled");
            LOG_I("Level 0 Discovery: Features: [%d] '%a'\r\n", Parsed.LockingFeature.Locked,              "Locked");
            LOG_I("Level 0 Discovery: Features: [%d] '%a'\r\n", Parsed.LockingFeature.MediaEncryption,     "Media Encryption");
            LOG_I("Level 0 Discovery: Features: [%d] '%a'\r\n", Parsed.LockingFeature.MbrEnabled,          "MBR Enabled");
            LOG_I("Level 0 Discovery: Features: [%d] '%a'\r\n", Parsed.LockingFeature.MbrDone,             "MBR Done");
            LOG_I("Level 0 Discovery: Features: [%d] '%a'\r\n", !Parsed.LockingFeature.MbrShadowSupported, "MBR Shadowing Not Supported");
            break;
        }
        case TCG_FEATURE_OPAL_SSC_V1_0_0: {
            SeenBit = NVME_TCG_DISCOVERY_SEEN_OPAL_V1;
            Priority = 3; Kind = NVME_TCG_SSC_KIND::Opal1;
            break;
        }
        case TCG_FEATURE_OPAL_SSC_V2_0_0: {
            SeenBit = NVME_TCG_DISCOVERY_SEEN_OPAL_V2;
            Priority = 4; Kind = NVME_TCG_SSC_KIND::Opal2;
            break;
        }
        case TCG_FEATURE_PYRITE_SSC: {
            SeenBit = NVME_TCG_DISCOVERY_SEEN_PYRITE_V1;
            Priority = 1; Kind = NVME_TCG_SSC_KIND::Pyrite1;
            break;
        }
        case TCG_FEATURE_PYRITE_SSC_V2_0_0: {
            SeenBit = NVME_TCG_DISCOVERY_SEEN_PYRITE_V2;
            Priority = 2; Kind = NVME_TCG_SSC_KIND::Pyrite2;
            break;
        }
        default:
            break; // 忽略格式有效的未知特征，以兼容后续扩展
        }
        if ((Seen & SeenBit) != 0) {
            return EFI_COMPROMISED_DATA;
        }
        Seen |= SeenBit;
        if (Priority != 0) {
            if (Length < sizeof(OPAL_SSCV2_FEATURE_DESCRIPTOR) - 4) {
                return EFI_COMPROMISED_DATA;
            }
            UINT16 BaseComId = GetBe16(Feature + 4);
            UINT16 Count = GetBe16(Feature + 6);
            if (BaseComId == 0 || Count == 0 || (UINT32)BaseComId + Count > 65536) {
                return EFI_COMPROMISED_DATA;
            }
            // 只保留最高优先级
            // OPAL V2 > OPAL V1 > PYRITE V2 > PYRITE V1
            if (Priority > BestPriority) {
                BestPriority = Priority;
                Parsed.Kind = Kind;
                Parsed.BaseComId = BaseComId;
                Parsed.NumberOfComIds = Count;
            }
            LOG_I("Level 0 Discovery: TCG SSC: %d\r\n", Kind);
        }
        
        Offset += Length + 4;
    }
    if ((Seen & NVME_TCG_DISCOVERY_REQUIRED_FEATURES) != NVME_TCG_DISCOVERY_REQUIRED_FEATURES || !Sync ||
        !Parsed.LockingFeature.LockingSupported || BestPriority == 0) {
            LOG_W("Level 0 Discovery: TCG SSC not available\r\n");
            return EFI_UNSUPPORTED;
    }
    *Discovery = Parsed;
    return EFI_SUCCESS;
}
}

NVMeSecurity::NVMeSecurity(IN NVMeCommand &Commands)
    : _commands(Commands), _last_tcg{}, _has_tcg(FALSE) {
    _ResetResult();
}

VOID NVMeSecurity::_ResetResult() {
    _has_tcg = FALSE;
    _last_tcg = TCG_SECURITY_RESULT{ TcgResultFailure, 0xFF, TcgResultSuccess, EFI_SUCCESS };
}
BOOLEAN NVMeSecurity::HasTcgResult() const { return _has_tcg; }
CONST TCG_SECURITY_RESULT &NVMeSecurity::GetLastTcgResult() const { return _last_tcg; }

EFI_STATUS NVMeSecurity::ReadDiscovery(OUT NVME_TCG_DISCOVERY *Discovery) {
    // 命令：TCG_OPAL_SECURITY_PROTOCOL_1 + ComID 1，读取 Level 0 Discovery
    //                                             -> Parse 处理所有 Discovery 数据
    _ResetResult();
    if (Discovery == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    ZeroMem(Discovery, sizeof(*Discovery));
    NVME_SECURITY_PROTOCOLS Protocols = {};
    EFI_STATUS Status = ReadSecurityProtocols(&Protocols);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (!Protocols.TcgSscSupported) {
        return EFI_UNSUPPORTED;
    }
    UINT8 Buffer[DiscoveryCapacity] = {};
    UINTN Transferred;
    Status = _commands.Receive(TCG_OPAL_SECURITY_PROTOCOL_1, 1, sizeof(Buffer), Buffer, &Transferred);
    return Status == EFI_SUCCESS ? ParseDiscovery(Buffer, (UINT32)Transferred, Discovery) : Status;
}

EFI_STATUS NVMeSecurity::ReadSecurityProtocols(OUT NVME_SECURITY_PROTOCOLS *Protocols) {
    // 命令：TCG_SECURITY_PROTOCOL_INFO -> 获取可用协议
    //                                     0x01 TCG_OPAL_SECURITY_PROTOCOL_1 （Level 0 Discovery)
    //                                     0xEF TCG_SECURITY_PROTOCOL_ATA_DEVICE_SERVER_PASS (ATA 密码安全协议)
    _ResetResult();
    if (Protocols == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    ZeroMem(Protocols, sizeof(*Protocols));
    UINT8 ProtocolList[512] = {};
    UINTN Transferred;

    // 查询支持的安全协议列表。
    EFI_STATUS Status = _commands.Receive(
        TCG_SECURITY_PROTOCOL_INFO, 0, sizeof(ProtocolList), ProtocolList, &Transferred);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (Transferred < 8) {
        return EFI_COMPROMISED_DATA;
    }

    /*
     *  [0..5] - Reserved
     *  [6..7] - Count  
     *  [8...] - Data (protos)
     */
    
    UINT16 Count = GetBe16(ProtocolList + 6);
    if (Count > Transferred - 8) {
        return EFI_COMPROMISED_DATA;
    }
    NVME_SECURITY_PROTOCOLS Parsed = {};
    for (UINTN Index = 0; Index < Count; Index++) {
        if (ProtocolList[8 + Index] == TCG_OPAL_SECURITY_PROTOCOL_1) {
            Parsed.TcgSscSupported = TRUE;
            LOG_I("Proto list: '%a' available\r\n", "TCG_OPAL_SECURITY_PROTOCOL_1");
        }
        if (ProtocolList[8 + Index] == TCG_SECURITY_PROTOCOL_ATA_DEVICE_SERVER_PASS) {
            Parsed.AtaSecuritySupported = TRUE;
            LOG_I("Proto list: '%a' available\r\n", "TCG_SECURITY_PROTOCOL_ATA_DEVICE_SERVER_PASS");
        }
    }
    *Protocols = Parsed;
    return EFI_SUCCESS;
}

EFI_STATUS NVMeSecurity::ReadAtaSecurityStatus(OUT NVME_ATA_SECURITY_STATUS *Ata) {
    // 命令：TCG_SECURITY_PROTOCOL_ATA_DEVICE_SERVER_PASS + ATA_SECURITY_GET_STATUS -> 获取状态
    _ResetResult();
    if (Ata == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    ZeroMem(Ata, sizeof(*Ata));
    NVME_SECURITY_PROTOCOLS Protocols = {};
    EFI_STATUS Status = ReadSecurityProtocols(&Protocols);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (!Protocols.AtaSecuritySupported) {
        return EFI_SUCCESS;
    }
    UINT8 Buffer[16] = {};
    UINTN Transferred;
    Status = _commands.Receive(
        TCG_SECURITY_PROTOCOL_ATA_DEVICE_SERVER_PASS, ATA_SECURITY_GET_STATUS, sizeof(Buffer), Buffer, &Transferred);
    if (Status != EFI_SUCCESS) {
        return Status;
    }

    /*
     *  [0]      - RESERVED
     *  [1]      - PARAMETER LIST LENGTH (0Eh)
     *  [2..3]   - SECURITY ERASE TIME
     *  [4..5]   - ENHANCED SECURITY ERASE TIME
     *  [6..7]   - MASTER PASSWORD IDENTIFIER
     *  [8] BIT0 - MAXSET
     *  [9] BIT0 - S_SUPRT
     *      BIT1 - S_ENABLD
     *      BIT2 - LOCKED
     *      BIT3 - FROZEN
     *      BIT4 - PWCNTEX
     *      BIT5 - EN_ER_SUP
     */

    // ATA 安全协议信息的长度不包含长度字段自身的 2 字节
    if (Transferred != sizeof(Buffer) || GetBe16(Buffer) != 14) {
        return EFI_COMPROMISED_DATA;
    }
    NVME_ATA_SECURITY_STATUS Parsed = {};
    UINT8 Flag = Buffer[9];

    Parsed.ProtocolSupported = TRUE;
    Parsed.SecurityFeature.Supported = (Flag & BIT0) != 0;
    LOG_I("ATA Security: %a\r\n", Parsed.SecurityFeature.Supported ? "Supported" : "Not Supported");
    if (Parsed.SecurityFeature.Supported) {
        Parsed.SecurityFeature.Enabled                   = (Flag & BIT1) != 0;
        Parsed.SecurityFeature.Locked                    = (Flag & BIT2) != 0;
        Parsed.SecurityFeature.Frozen                    = (Flag & BIT3) != 0;
        Parsed.SecurityFeature.CountExpired              = (Flag & BIT4) != 0;
        Parsed.SecurityFeature.EnhancedEraseSupported    = (Flag & BIT5) != 0;
        Parsed.SecurityFeature.MaximumSecurityLevel      = (Buffer[8] & BIT0) != 0;
        Parsed.SecurityFeature.SecurityEraseTime         = GetBe16(Buffer + 2);
        Parsed.SecurityFeature.EnhancedSecurityEraseTime = GetBe16(Buffer + 4);
        Parsed.SecurityFeature.MasterPasswordIdentifier  = GetBe16(Buffer + 6);

        LOG_I("ATA Security: Features: [%d] '%a'\r\n", Parsed.SecurityFeature.Enabled,                "S_ENABLD");
        LOG_I("ATA Security: Features: [%d] '%a'\r\n", Parsed.SecurityFeature.Locked,                 "LOCKED");
        LOG_I("ATA Security: Features: [%d] '%a'\r\n", Parsed.SecurityFeature.Frozen,                 "FROZEN");
        LOG_I("ATA Security: Features: [%d] '%a'\r\n", Parsed.SecurityFeature.CountExpired,           "PWCNTEX");
        LOG_I("ATA Security: Features: [%d] '%a'\r\n", Parsed.SecurityFeature.EnhancedEraseSupported, "EN_ER_SUP");
        LOG_I("ATA Security: Features: [%d] '%a'\r\n", Parsed.SecurityFeature.MaximumSecurityLevel,   "MAXSET");
        LOG_I("ATA Security: Features: [0x%04x] '%a'\r\n", Parsed.SecurityFeature.SecurityEraseTime,         "SECURITY ERASE TIME");
        LOG_I("ATA Security: Features: [0x%04x] '%a'\r\n", Parsed.SecurityFeature.EnhancedSecurityEraseTime, "ENHANCED SECURITY ERASE TIME");
        LOG_I("ATA Security: Features: [0x%04x] '%a'\r\n", Parsed.SecurityFeature.MasterPasswordIdentifier,  "MASTER PASSWORD IDENTIFIER");
    }
    *Ata = Parsed;
    return EFI_SUCCESS;
}

EFI_STATUS NVMeSecurity::UnlockAtaUser(IN CONST UINT8 *Password, IN UINT32 PasswordSize) {
    _ResetResult();
    if (Password == NULL || PasswordSize != 32) {
        return EFI_INVALID_PARAMETER;
    }
    NVME_ATA_SECURITY_STATUS Ata = {};
    EFI_STATUS Status = ReadAtaSecurityStatus(&Ata);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (!Ata.ProtocolSupported || !Ata.SecurityFeature.Supported) {
        return EFI_UNSUPPORTED;
    }
    if (!Ata.SecurityFeature.Enabled) {
        return EFI_NOT_READY;
    }
    if (!Ata.SecurityFeature.Locked) {
        return EFI_ALREADY_STARTED;
    }
    if (Ata.SecurityFeature.Frozen || Ata.SecurityFeature.CountExpired) {
        return EFI_ACCESS_DENIED;
    }
    /*
     *  [00]       - Reserved
     *  [01] BIT0  - MSTRPW
     *  [02..33]   - Password
     *  [34..35]   - Reserved
     */
    UINT8 Buffer[36] = {};
    CopyMem(Buffer + 2, Password, PasswordSize);
    Status = _commands.Send(TCG_SECURITY_PROTOCOL_ATA_DEVICE_SERVER_PASS, ATA_SECURITY_UNLOCK, sizeof(Buffer), Buffer);
    ZeroMem(Buffer, sizeof(Buffer));
    if (Status != EFI_SUCCESS) {
        return Status; // 不重发；超时不能证明设备状态未改变
    }
    Status = ReadAtaSecurityStatus(&Ata);
    if (Status == EFI_SUCCESS &&
        (!Ata.ProtocolSupported || !Ata.SecurityFeature.Supported ||
         !Ata.SecurityFeature.Enabled || Ata.SecurityFeature.Locked)) {
        return EFI_DEVICE_ERROR;
    }
    return Status;
}

EFI_STATUS NVMeSecurity::FreezeAtaSecurity() {
    _ResetResult();
    NVME_ATA_SECURITY_STATUS Ata = {};
    EFI_STATUS Status = ReadAtaSecurityStatus(&Ata);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (!Ata.ProtocolSupported || !Ata.SecurityFeature.Supported) {
        return EFI_UNSUPPORTED;
    }
    if (Ata.SecurityFeature.Locked) {
        return EFI_ACCESS_DENIED;
    }
    if (Ata.SecurityFeature.Frozen) {
        return EFI_SUCCESS;
    }
    // SAT Freeze Lock：Specific=0005h，传输长度为零，不包含密码参数块。
    Status = _commands.Send(
        TCG_SECURITY_PROTOCOL_ATA_DEVICE_SERVER_PASS, ATA_SECURITY_FREEZE_LOCK, 0, NULL);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    Status = ReadAtaSecurityStatus(&Ata);
    if (Status == EFI_SUCCESS &&
        (!Ata.ProtocolSupported || !Ata.SecurityFeature.Supported ||
         Ata.SecurityFeature.Locked || !Ata.SecurityFeature.Frozen)) {
        return EFI_DEVICE_ERROR;
    }
    return Status;
}

EFI_STATUS NVMeSecurity::_Prepare(
    IN CONST UINT8 *Pin, IN UINT32 PinSize, OUT NVME_TCG_DISCOVERY *Discovery
) {
    _ResetResult();
    if (Pin == NULL || PinSize == 0 || PinSize > 32) {
        return EFI_INVALID_PARAMETER;
    }
    EFI_STATUS Status = ReadDiscovery(Discovery);
    if (Status == EFI_SUCCESS && !Discovery->LockingFeature.LockingEnabled) {
        return EFI_NOT_READY; // 不自动激活或执行初始化配置
    }
    return Status;
}

EFI_STATUS NVMeSecurity::ReadGlobalRangeUser1(
    IN CONST UINT8 *Pin, IN UINT32 PinSize, OUT TCG_SECURITY_GLOBAL_RANGE *Range
) {
    _ResetResult();
    if (Range == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    ZeroMem(Range, sizeof(*Range));
    NVME_TCG_DISCOVERY Discovery = {};
    EFI_STATUS Status = _Prepare(Pin, PinSize, &Discovery);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    TCGSecurity Security(_commands.GetSecurityCommandProtocol(), 0, Discovery.BaseComId, _commands.GetIoAlign());
    Status = Security.ReadGlobalRangeUser1(Pin, PinSize, Range);
    _last_tcg = Security.GetLastResult();
    _has_tcg = TRUE;
    return Status;
}

EFI_STATUS NVMeSecurity::UnlockGlobalRangeUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize) {
    NVME_TCG_DISCOVERY Discovery = {};
    EFI_STATUS Status = _Prepare(Pin, PinSize, &Discovery);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    TCGSecurity Security(_commands.GetSecurityCommandProtocol(), 0, Discovery.BaseComId, _commands.GetIoAlign());
    Status = Security.UnlockUser1(Pin, PinSize);
    TCG_SECURITY_RESULT Result = Security.GetLastResult();
    if (Status == EFI_SUCCESS) {
        NVME_TCG_DISCOVERY After = {};
        Status = ReadDiscovery(&After);
        if (Status == EFI_SUCCESS &&
            (!After.LockingFeature.LockingEnabled || After.LockingFeature.Locked)) {
            LOG_E("TCG unlock read-back failed: LockingEnabled=%u Locked=%u\r\n",
                  After.LockingFeature.LockingEnabled, After.LockingFeature.Locked);
            Status = EFI_DEVICE_ERROR;
        }
    }
    _last_tcg = Result; // Discovery 会清除诊断；保留本次 Set/EndSession 的结果。
    _has_tcg = TRUE;
    return Status;
}

EFI_STATUS NVMeSecurity::SetMbrDoneUser1(IN CONST UINT8 *Pin, IN UINT32 PinSize) {
    NVME_TCG_DISCOVERY Discovery = {};
    EFI_STATUS Status = _Prepare(Pin, PinSize, &Discovery);
    if (Status != EFI_SUCCESS) {
        return Status;
    }
    if (!Discovery.LockingFeature.MbrShadowSupported) {
        return EFI_UNSUPPORTED;
    }
    TCGSecurity Security(_commands.GetSecurityCommandProtocol(), 0, Discovery.BaseComId, _commands.GetIoAlign());
    Status = Security.MbrDoneUser1(Pin, PinSize);
    TCG_SECURITY_RESULT Result = Security.GetLastResult();
    if (Status == EFI_SUCCESS) {
        Status = ReadDiscovery(&Discovery);
        if (Status == EFI_SUCCESS && !Discovery.LockingFeature.MbrDone) {
            Status = EFI_DEVICE_ERROR;
        }
    }
    _last_tcg = Result; // 在 Discovery 读回验证后保留 Set 操作的诊断结果
    _has_tcg = TRUE;
    return Status;
}
