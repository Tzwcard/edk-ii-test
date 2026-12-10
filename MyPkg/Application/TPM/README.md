# TPM

## 目的

- 封装 TPM 操作

## 资料

- https://medias.cdn.trustedcomputinggroup.org/production/Trusted_Platform_Module_2_0_Library_Part_3_Commands_Version_185_pub_87a5c10230.pdf

## Basic

- 通过 TCG2 Protocol 发送的命令基本都要有：

| Type | Name | Description |
| :--- | :--- | :---: |
| TPMI_ST_COMMAND_TAG | tag | TPM_ST_SESSIONS<br>TPM_ST_NO_SESSIONS |
| UINT32 | commandSize | 命令长度 |
| TPM_CC | commandCode | 命令码 |

- 返回的命令都需要：

| Type | Name | Description |
| :--- | :--- | :---: |
| TPM_ST | tag | 成功时与发送相同<br>失败看具体版本/实现等<br>例如 TPM_ST_NOSESSIONS / TPM_TAG_RSP_COMMAND |
| UINT32 | responseSize | 返回长度 |
| TPM_RC | responseCode | 返回码 |

- 例如上述文档`129~130`页的`TPM2_GetRandom`，伪代码就是
``` C++
// Sender
command.tag         = TPM_ST_NO_SESSIONS;
command.commandSize = 2;
command.commandCode = TPM_CC_GetRandom;

UINT16      req_len = 32;

memcpy(command.payload, &req_len, sizeof(UINT16));

// Comm
TCG2SubmitCommand(command, response);

// Receiver
response.tag;          // <- TPM_ST_NO_SESSIONS
response.responseSize; // <- 返回字节数
response.responseCode; // <- TPM_RC_SUCCESS: 成功
response.payload;      // 获得的随机数
```