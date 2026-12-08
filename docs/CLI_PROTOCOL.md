# CLI JSON 协议 v1

使用本机 `sky-channel-login.exe`。下面的参数为独立 argv 元素，使用宿主的参数列表传递 Windows 路径。全局参数 `--json` 产生无 BOM UTF-8 JSON，`--vault <path>` 选择本机库。单次命令输出一个换行终止的 JSON 对象。交互命令使用 NDJSON，每行一个对象，事件立即刷新。退出码 `0` 成功，`1` 操作失败，`2` 参数错误，`130` Ctrl+C 取消。QR 用户主动取消可收到 `error/canceled`。UC 显式 `cancel` 或 stdin EOF 安静退出。

对 `login web-config` 和 `login web-complete` 使用重定向的私有本机管道。这两个命令的 Cookie 数据和捕获数据、UC stdin 中的密码、验证码都属于敏感输入。其他响应、错误和诊断不包含协议凭证。`userId` 是业务身份标识，为界面显示使用 `maskedUserId`。宿主应避免保存或记录任何网页登录配置、浏览器消息和 stdin 原文。

## 共享类型

- `Account` 必有 `id`, `channel`, `channelLabel`, `displayName`, `maskedUserId`, `userId`, `status`, `statusNote`（字符串），`createdAt`（RFC 3339 时间），`lastVerifiedAt`、`expiresAt`（RFC 3339 时间或 null）。`status` 为 `valid`、`expired`、`error`。
- `channel` 为 `huawei`, `myapp-wechat`, `myapp-qq`, `bilibili`, `m4399`, `vivo`, `uc`, `honor`。
- `Error` 为 `{ "ok": false, "message": string, "code": string, "credentialExpired": false, "account": null }`。常见 `code` 包括 `invalid_arguments`, `invalid_path`, `not_found`, `failed`, `canceled`。登录事件命令使用 `event: "error"`。
- `Operation` 为 `{ "ok": boolean, "message": string, "credentialExpired": boolean, "account": Account|null }`。仅明确的凭证拒绝可置 `credentialExpired: true`。网络波动保留原有有效状态。

## 版本与账号

| 命令 | stdout 成功对象 |
| --- | --- |
| `version --json` | `{ "ok": true, "version": "1.0.0", "protocolVersion": 1, "license": "GPL-3.0-or-later", "channels": ["huawei","myapp-wechat","myapp-qq","bilibili","m4399","vivo","uc","honor"], "brokerAvailable": true }` |
| `accounts list --json` | `{ "ok": true, "accounts": Account[] }`，空库返回空数组 |
| `accounts delete --id <id> --json` | `{ "ok": true, "message": string }`，不存在返回 `Error` |
| `accounts import --source <path> --source-entropy <text> --json` | `{ "ok": true, "imported": integer }`。导入 `Accounts` 与设备档案的兼容 DPAPI CurrentUser JSON 库，只写入新目标库。既有目标库返回 `imported: 0`。 |

## 扫码

`login qr --channel <huawei|myapp-wechat|myapp-qq|honor> --json` 在 stdout 发送以下对象。可通过 stdin 发 `{"cmd":"cancel"}` 取消。无需通过 stdin 启动会话。

```jsonl
{"event":"qr","qrPngBase64":"<base64 PNG>","expiresAt":"2026-01-01T12:00:00+00:00","message":"请扫码"}
{"event":"status","state":"waiting","message":"等待扫码…"}
{"event":"status","state":"scanned","message":"请在手机上确认"}
{"event":"done","account":{"id":"example","channel":"honor","channelLabel":"荣耀","displayName":"测试","userId":"example","maskedUserId":"exa***ple","status":"valid","statusNote":"","createdAt":"2026-01-01T12:00:00+00:00","lastVerifiedAt":null,"expiresAt":null},"message":"账号已保存。"}
```

终止事件为 `done`（带 `Account`）或 `{"event":"error","code":"expired|canceled|failed","message":string}`。只会发送状态变化所对应的 `status`。

## 九游

`login uc --json` 通过一对管道交互。每行 stdin 对应一个 stdout 对象。`send_sms` 和 `login` 的手机号为 11 位中国大陆号码。成功 `done` 后会话终止。

| stdin 对象 | stdout 对象 |
| --- | --- |
| `{"cmd":"send_sms","phone":string}` | `{"event":"sms_sent","message":string}` |
| `{"cmd":"login","phone":string,"mode":"sms\|password","input":string}` | `{"event":"choices","accounts":[{"id":string,"name":string},...]}` 或 `{"event":"done","account":Account}` |
| `{"cmd":"choose","accountId":string}` | `{"event":"done","account":Account}`。使用当前 `choices` 中的 ID。 |
| `{"cmd":"cancel"}` 或 EOF | 退出 |

出错返回 `{"event":"error","message":string}`，允许在当前会话重试。密码和验证码仅保存在登录流程的短期内存，账号选择阶段由引擎保留所需的会话材料。

## 网页宿主

`login web-config --channel <bilibili|m4399|vivo> [--account-id <id>] --json` 返回一个对象，各字段如下。

| 字段 | 类型和用途 |
| --- | --- |
| `channel`, `title`, `startUrl`, `captureScript` | 字符串。创建窗口时将脚本注册为文档创建脚本，再导航到官方 HTTPS 页。 |
| `width`, `height` | 整数，建议窗口大小。 |
| `clearBrowsingData` | 布尔值。为 true 时清理该渠道的浏览器资料。 |
| `profileKey` | 空字符串或 64 位十六进制资料目录键。新增长期资料使用临时目录，完成后按回包 `profileKey` 归档。 |
| `trustedOrigin`, `trustedPath` | HTTPS origin 与可空精确路径。只接收匹配来源的 WebView2 消息。 |
| `captureType`, `statusMessages` | 捕获消息的 `type` 字符串及可空的 `type`/提示文案字典。状态消息可显示在窗口中。 |
| `cookieDomains`, `cookiesToRestore` | 可空域名数组及 Cookie 对象数组。只保存匹配声明域名的 Cookie。每个 Cookie 包含字符串 `name`, `value`, `domain`, `path`，布尔 `secure`, `httpOnly`，可空 RFC 3339 `expires`。 |

`login web-complete --channel <channel> [--account-id <id>] --json` 从重定向的 stdin 读取一行对象。B站捕获 `uid`, `secret`, `uname`。4399 捕获 `uid`, `state`, `accessToken`, `refreshToken`, `nick`。vivo 捕获 `uid`, `token`, `name`，宿主附加 `cookies`。相应网页脚本发送这些字段，宿主可以原样转发并附加 Cookie。已指定账号时引擎校验返回的游戏身份。

成功返回 `{"event":"done","account":Account,"warning":string|null,"profileKey":string}`。B站未实名会在 `warning` 返回中文提示。失败返回 `{"event":"error","code":string,"message":string}`。`login web` 为自带的 WebView2 交互命令，适合直接从终端使用。

## 验活与启动

| 命令 | stdout |
| --- | --- |
| `verify --id <id> --json` | `Operation`，验活并保存可能轮换的凭证。 |
| `prepare-ticket --id <id> --sky-exe <path> --ticket-out <new-file> --json` | `Operation`。指定父目录已存在、新文件尚未存在。成功后可调用 `sky-channel-broker.exe --ticket-file <path>`。文件含短期敏感票据，宿主应限制访问并尽快交给代理。代理读取后删除文件。 |
| `launch --id <id> --sky-exe <path> [--sandbox <name> --sandboxie-start <path>] --json` | `Operation`。自动准备一次性票据并调同目录代理。`ok` 表示启动请求已提交。 |

账号和设备写入使用独占文件锁及原子替换。同一账号的轮换串行处理，独立账号可并发启动。
