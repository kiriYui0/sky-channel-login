# sky-channel-login

`sky-channel-login` 是完全独立、免费的光·遇（`ma75`）PC 渠道服命令行工具。它支持华为、应用宝（微信和 QQ）、B站、4399、vivo、九游和荣耀，共七个渠道、八种登录入口。它可以独立完成扫码、网页登录、短信或密码登录、加密保存凭证、验活续期和启动游戏。工具以 **GNU GPLv3 或更高版本**开源。协议实现衍生自 [KKeygen/idv-login](https://github.com/KKeygen/idv-login/)。详见 [LICENSE](LICENSE) 与 [LICENSES](LICENSES/)。

命令行和 [公开 JSON 协议](docs/CLI_PROTOCOL.md) 都可独立使用。其他程序可以通过启动外部进程和读写标准输入输出集成。下载包同时提供独立的 CLI 和同目录的 Windows 启动代理。

## 使用

解压 Windows x64 发布包，将 `sky-channel-login.exe`、`sky-channel-broker.exe` 与其运行时文件保留在同一目录。使用 `login web` 需要 [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)。

```powershell
.\sky-channel-login.exe version
.\sky-channel-login.exe login qr --channel huawei
.\sky-channel-login.exe login qr --channel myapp-wechat
.\sky-channel-login.exe login qr --channel myapp-qq
.\sky-channel-login.exe login qr --channel honor
.\sky-channel-login.exe login web --channel bilibili
.\sky-channel-login.exe login web --channel m4399
.\sky-channel-login.exe login web --channel vivo
.\sky-channel-login.exe login uc
.\sky-channel-login.exe accounts list
.\sky-channel-login.exe verify --id <账号ID>
.\sky-channel-login.exe launch --id <账号ID> --sky-exe 'D:\Games\Sky\Sky.exe'
.\sky-channel-login.exe launch --id <账号ID> --sky-exe 'D:\Games\Sky\Sky.exe' --sandbox Box1 --sandboxie-start 'C:\Program Files\Sandboxie-Plus\Start.exe'
.\sky-channel-login.exe accounts delete --id <账号ID>
```

- `version --json` 返回版本、协议版本、登录入口及代理可用状态。
- `login web --channel vivo --account-id <账号ID>` 重用已有小号的浏览器资料。`login web-config` 和 `login web-complete` 供本机图形宿主在私有管道内协作。
- `login qr` 在临时目录保存二维码 PNG，在终端显示其路径并等待确认。`login uc` 可发送短信、输入验证码或使用密码，并在有多个游戏账号时提示选择。
- `prepare-ticket --id <账号ID> --sky-exe <路径> --ticket-out <新文件>` 生成供同目录代理使用的短期票据文件。正常命令行启动使用 `launch` 即可。
- `accounts import --source <路径> --source-entropy <标识>` 可将同一 Windows 用户先前的兼容加密凭证库导入尚未创建的新库。参数中的标识是 DPAPI 加密上下文，凭证只在进程内解密并重新加密。
- 数据库默认位于 `%LOCALAPPDATA%\sky-channel-login\vault.dat`，可用全局 `--vault <路径>` 指定其他库。账号密码通过交互式输入或私有 stdin 管道传入。凭证以 Windows DPAPI 当前用户作用域保存。

## 构建与发布

需要 Windows x64 和 .NET 10 SDK。

```powershell
dotnet build SkyChannelLogin.sln -c Release
dotnet test SkyChannelLogin.sln -c Release
dotnet run --project tests\SkyChannelLogin.Tests\SkyChannelLogin.Tests.csproj -c Release
dotnet publish src\SkyChannelLogin\SkyChannelLogin.csproj -c Release -r win-x64 --self-contained true -o dist\win-x64
```

推送 `v*` 标签后，GitHub Actions 运行测试，发布附源码标签的 Windows x64 压缩包及 `SHA256SUMS.txt`。源码、项目文件、依赖版本和发布工作流均在本仓库。
