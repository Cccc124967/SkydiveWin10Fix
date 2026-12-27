# SkydiveWin10Fix

[English](README.md) · [根因分析](docs/ROOT_CAUSE.md) · [Releases](../../releases)

一个非官方的、开源的 Windows 10 兼容修复小工具，用于绕过 Skydive 桌面功能的
**“Couldn't connect to Skydive”** 报错。

> **当前版本 v0.2.0，只验证了一个精确的 Skydive 版本。**
> 本项目与 OpenAI 无关联、未获其认可，不绕过登录、订阅、额度、付费或 TLS 校验。

## 先看已验证范围

| 环境 | 状态 |
|---|---|
| Windows 10 22H2 x64（19045.6466） + OpenAI.Codex **26.1218.6710.0 x64** | 已测试 |
| `Skydive.exe` 大小 13,895,984 字节，SHA-256 `889A934F2D68CB5109C9BD70BC2DC812CD0B8C76342BD1E9E2C909FA94F7366A` | 已测试 |
| **Clash Verge 系统代理**（`127.0.0.1:7897`）导入 WinHTTP，**TUN 关闭** | **✅ 实测生效** |
| TUN 模式 | **❌ 未测试。开发机开启 TUN 会漏 DNS，因此所有测试都在 TUN 关闭下完成。** |
| 其他 Skydive/Codex 版本、其他 Win10 构建、Windows 11、纯 SOCKS/PAC/其他代理工具 | 未测试；工具会拒绝未知 Skydive 哈希，不会硬打补丁 |

## 原理（一句话版）

Skydive 调用了 `WinHttpSetOption(..., 195 /* WINHTTP_OPTION_DISABLE_GLOBAL_POOLING */, ...)`。
这台 Win10 的 WinHTTP 对其返回 `FALSE`、`GetLastError()=12009`（不支持该选项）。
Skydive 把“不支持这个可选连接池设置”当成致命错误，一条 `je` 直接跳到连接失败界面，
根本没开始连网。

工具只把**正在运行的 Skydive 进程内存里**这条 `je`（6 字节
`0F 84 DD 02 00 00`）临时改成 6 个 NOP（`90`）。原安装文件一个字节都不改。

另一个独立的坑：Clash Verge 的“系统代理”改的是当前用户 WinINet 设置，而 Skydive
用的 WinHTTP 默认配置是机器级、两者不自动同步。所以还要让 WinHTTP 走你的 HTTP 代理：

```powershell
netsh winhttp import proxy source=ie
```

工具会先检测，只有 WinHTTP 为 Direct 且存在当前用户 HTTP 代理时才询问是否导入。
详细的反汇编偏移、字节、验证环境见 [docs/ROOT_CAUSE.md](docs/ROOT_CAUSE.md)。

## 用法

### 最省事：双击交互

**v0.2.0 的新默认：常驻守护（guard）。** 启动一次后，可以放心开、关、重开
Skydive，不用每次都手动运行工具——但**别关掉那个黑色控制台窗口**，它现在就是守护进程。

1. 可以先打开 ChatGPT 桌面版并点开 **Skydive**，停在 `Couldn't connect to Skydive`
   界面即可（其他状态提示不影响）。先开工具再开 Skydive 也可以。
2. 运行 `SkydiveWin10Fix-v0.2.0-win-x64.exe`，在 UAC 弹窗点“是”。
3. 工具会检查 WinHTTP 代理并显示结果。如果 WinHTTP 是直连而当前用户系统代理已配置
   （例如 `127.0.0.1:7897`），会问你要不要导入，按 `Y` 回车。这是机器级设置；
   守护进程会记住是自己导入的，并在正常退出时恢复 Direct。
4. 等到校验通过并出现 `result: patched OK` 后，回到 Skydive 点 **Retry**。
   **保持这个控制台窗口开着**，它在守护模式里循环检查。
5. 以后正常退出 Skydive 就行。守护进程不会退出：下次再打开 Skydive 的新进程，它会
   自动重新校验哈希并打补丁。磁盘文件始终字节不改，只改进程内的临时内存。
6. 不想守护时，在窗口里按 **Ctrl+C**（推荐），或者直接关掉该控制台窗口，或注销/关机。
   对于**本守护进程打过补丁且还活着**的 Skydive，会先把那 6 个字节写回原始值；
   如果 Skydive 已经自行退出，内存随进程消失，不需要写回。如果代理是本守护进程导入的，
   正常退出时会把 WinHTTP 恢复为 Direct，并打印
   `Guard ended cleanly. No OpenAI files were written.`

> 初始等待 Skydive 出现默认最多 45 秒；守护循环本身没有时间上限，每 250ms 检查一次。
> 同时存在多个通过哈希校验的 Skydive 进程时，会全部纳入守护。
>
> 如果守护进程被强杀、崩溃或断电：仍活着的已打补丁 Skydive 会一直保持到它自己退出；
> WinHTTP 代理属于普通 Windows 持久设置，不会随崩溃消失。若守护进程没来得及清理，
> 用 `--restore-proxy` 或 `netsh winhttp reset proxy` 恢复。详见
> [限制与恢复](#限制与恢复)。

### 管理员 PowerShell 里运行

```powershell
.\SkydiveWin10Fix.exe
```

默认同样是守护模式。如果你确实想要 v0.1 那种“打一次就退出、下次重开自己再运行”的行为：

```powershell
.\SkydiveWin10Fix.exe --once
```

### 只看诊断，不改任何东西

```powershell
.\SkydiveWin10Fix.exe --status
```

会显示 WinHTTP 默认代理、当前用户 WinINet 代理、官方 Skydive 的 PID 和路径、
磁盘上的文件大小/SHA-256、是否在已知版本表里、模块基址、hook 地址和当前 6 字节
是原始/已打过/异常。非管理员运行时仍可用，但可能看不到高权限进程，会给出提示。

### 还原

守护模式正常退出（Ctrl+C、关窗口、注销）会还原**它自己打过的**内存补丁，并重置
**它自己导入的**代理。一次性模式（含 `--once`）不会主动还原，内存补丁随 Skydive
退出而消失，代理设置则保留给下次使用。

如果 **本工具** 帮你导入过 WinHTTP 代理，并且你想恢复原来的 Direct：

```powershell
.\SkydiveWin10Fix.exe --restore-proxy
# 或者管理员命令行手动：
netsh winhttp reset proxy
```

`--restore-proxy` 重置的是**机器级 WinHTTP 默认代理**。如果原本就有管理员或其它
软件配置好的 WinHTTP 代理，本工具不会覆盖它，那种情况下也不要随意 reset。

### 限制与恢复

- **v0.2 守护的验证范围：** 补丁/还原状态机由 `--self-test` 覆盖并通过；实际内存
  hook 已在真实 Skydive 上验证有效。完整交互式 Ctrl+C/关闭控制台路径没有在 UAC
  高权限会话里由开发环境跑过，请留意自己的终端行为，有问题带终端类型反馈。
- **正常停止：** Ctrl+C 或关闭控制台。只还原自己改过的进程；已退出的进程跳过；
  若目标已被其它途径恢复成原始字节，也视为无需还原。
- **守护被强杀：** 重新启动工具后，`--status`/启动检查能识别已打过补丁的 Skydive；
  新守护会继续观察但不宣称拥有该补丁。之前一次性打上的进程会一直保持到进程退出。
- **旧的 PowerShell hook 逃生舱：** 最初的 `hook_original.ps1` 只是开发用原型，不随工具发布，
  日常请用 exe。
- **TUN 提醒：** TUN 未测试，开发机开 TUN 会漏 DNS；请使用已验证的 Clash 系统代理
  + 关闭 TUN 路径。

## 命令行选项

| 选项 | 作用 |
|---|---|
| 无参数 | **守护模式（默认）**：校验并修补 Skydive，之后持续守护新进程 |
| `--guard` | 显式指定守护模式（与默认相同） |
| `--once` | 旧的一次性行为：打补丁、打印结果即退出，不持续守护、不主动还原 |
| `--yes` | 对导入代理的询问自动回答 Y（非交互/自动化用） |
| `--skip-proxy` | 只打内存补丁，不读取/修改 WinHTTP 代理 |
| `--no-wait` | 不等 Skydive 启动，找不到就失败 |
| `--wait 秒数` | 等待官方 Skydive 出现的最多秒数（默认 45，0–3600） |
| `--status` | 只读诊断，不写内存也不改代理 |
| `--restore-proxy` | 把 WinHTTP 默认代理重置为 Direct（会先确认） |
| `--self-test` | 私有缓冲区上测试打补丁、幂等、拒绝异常、还原、无需还原、重打和拒绝异常还原 |
| `--version` / `--help` | 版本/帮助，不提权 |
| `--no-pause` | 双击模式下结束前不等待回车 |

退出码：`0` 守护正常结束，或所有目标已成功打上/原本就已打上；`1` 至少一个目标被拒绝/
失败，或退出还原失败；`2` 没找到官方 Skydive 进程；`64` 命令行参数错误。

## 安全、隐私和已知限制

- **不修改磁盘上的 OpenAI 文件**，只对已校验哈希的进程内存写入；守护模式正常停止时
  会把原始 6 字节写回，强杀后的恢复见上。
- **不包含任何 OpenAI 二进制或资源**；仓库和 Release 只有本工具自己的代码、文档和 exe。
- **不截获/解密流量，不禁用 TLS 或登录、订阅、额度、付款校验**；只是跳过一条不支持的
  可选连接池标志。
- **无遥测、无联网上报**。工具本身不发送任何数据。
- WinHTTP 导入是机器级更改；工具会先问，并且已有 WinHTTP named proxy 时不动它。
- 工具未签名，且需要管理员权限 + 写其它进程内存，可能被 SmartScreen、Defender
  或 EDR 警告/拦截。可自行审计源码、本地编译并比对 Release SHA-256。
- 修改闭源客户端可能受其 EULA 或当地法律限制；仅供学习/兼容研究，不提供担保。
  如果 OpenAI 官方修复了此问题，应优先使用官方版本。

## 本地编译

环境：Visual Studio 2022+ 的 Desktop C++ 工作负载 + CMake 3.20+。

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release --parallel
.\build\Release\SkydiveWin10Fix.exe --version
.\build\Release\SkydiveWin10Fix.exe --self-test
```

链接静态 MSVC 运行库，产物是单个约 350 KB 的独立 `SkydiveWin10Fix.exe`。
`--self-test` 验证了首次打补丁、幂等二次调用、拒绝异常字节、恢复原始字节、已经原始时
无需还原、重新打补丁，以及拒绝异常状态还原。底层流程此前用调用相同 Win32 内存 API
的 PowerShell 原型在同一台机器验证：打补丁后 Skydive 出现 `Control computer` 控制条并接受输入。

## 如果要适配新版本

**不要绕过哈希检查。** 需要反汇编新版 `Skydive.exe`，确认
`WinHttpSetOption(..., 195, ...)` 返回值判断和 hook 处仍是六字节
`0F 84 DD 02 00 00`，再把精确 SHA-256、文件大小和 RVA 加进 `src/main.cpp`，
同时更新 `docs/ROOT_CAUSE.md`。具体见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 许可

[MIT](LICENSE)。独立社区项目，与 OpenAI 无关联、未获其背书。
