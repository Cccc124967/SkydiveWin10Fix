# SkydiveWin10Fix

[English](README.md) · [根因分析](docs/ROOT_CAUSE.md) · [Releases](../../releases)

一个非官方的、开源的 Windows 10 兼容修复小工具，用于绕过 Skydive 桌面功能的
**“Couldn't connect to Skydive”** 报错。

> **当前是 v0.1.0 原型，只验证了一个精确的 Skydive 版本。**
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

1. 先打开 ChatGPT 桌面版里的 **Skydive**，停在 `Couldn't connect to Skydive`
   界面即可（界面上的其他状态提示不影响工具操作）。
2. 运行 `SkydiveWin10Fix-v0.1.0-win-x64.exe`，在 UAC 弹窗点“是”。
3. 工具会校验精确哈希、检查 WinHTTP 代理。如果检测到 WinHTTP 是直连而系统代理是
   `127.0.0.1:7897`，会问你要不要导入，按 `Y` 回车。
4. 看到 `result: patched OK` 后，回到 Skydive 点 **Retry**。
5. 用完关掉 Skydive 即可；内存补丁随进程退出而消失。

> 工具最多会等待 45 秒让你去开 Skydive，所以也可以先启动工具再开 Skydive。

### 管理员 PowerShell 里运行

```powershell
.\SkydiveWin10Fix.exe
```

### 只看诊断，不改任何东西

```powershell
.\SkydiveWin10Fix.exe --status
```

会显示 WinHTTP 默认代理、当前用户 WinINet 代理、官方 Skydive 的 PID 和路径、
磁盘上的文件大小/SHA-256、是否在已知版本表里、模块基址、hook 地址和当前 6 字节
是原始/已打过/异常。非管理员运行时仍可用，但可能看不到高权限进程，会给出提示。

### 还原

内存补丁不需要还原，退出 Skydive 就没了；下次重开 Skydive 再运行一次工具即可
（代理配置会保留，通常只需导入一次）。

如果 **本工具** 帮你导入过 WinHTTP 代理，并且你想恢复原来的 Direct：

```powershell
.\SkydiveWin10Fix.exe --restore-proxy
# 或者管理员命令行手动：
netsh winhttp reset proxy
```

`--restore-proxy` 重置的是**机器级 WinHTTP 默认代理**。如果原本就有管理员或其它
软件配置好的 WinHTTP 代理，本工具不会覆盖它，那种情况下也不要随意 reset。

## 命令行选项

| 选项 | 作用 |
|---|---|
| 无参数 | 检查代理 → 等待官方 Skydive → 校验哈希 → 打内存补丁 |
| `--yes` | 对导入代理的询问自动回答 Y（非交互/自动化用） |
| `--skip-proxy` | 只打内存补丁，不读取/修改 WinHTTP 代理 |
| `--no-wait` | 不等 Skydive 启动，找不到就失败 |
| `--wait 秒数` | 等待官方 Skydive 出现的最多秒数（默认 45，0–3600） |
| `--status` | 只读诊断，不写内存也不改代理 |
| `--restore-proxy` | 把 WinHTTP 默认代理重置为 Direct（会先确认） |
| `--self-test` | 在当前进程私有缓冲区上测试校验→写入→回读，不碰任何 OpenAI 进程 |
| `--version` / `--help` | 版本/帮助，不提权 |
| `--no-pause` | 双击模式下结束前不等待回车 |

`--fix` 退出码：`0` 所有目标已成功打上或原本就已打上；`1` 至少一个被拒绝/失败；
`2` 没找到官方 Skydive 进程；`64` 命令行参数错误。

## 安全、隐私和已知限制

- **不修改磁盘上的 OpenAI 文件**，只对已校验哈希的进程内存写入；关闭 Skydive
  即失效，每次重开 Skydive 后要重新运行工具。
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

链接静态 MSVC 运行库，产物是单个约 330 KB 的独立 `SkydiveWin10Fix.exe`。
`--self-test` 验证了补丁函数的首次写入、幂等二次调用和异常字节拒绝。完整流程此前用
调用相同 Win32 内存 API 的 PowerShell 原型在同一台机器验证：打补丁后 Skydive
出现 `Control computer` 控制条并接受输入。

## 如果要适配新版本

**不要绕过哈希检查。** 需要反汇编新版 `Skydive.exe`，确认
`WinHttpSetOption(..., 195, ...)` 返回值判断和 hook 处仍是六字节
`0F 84 DD 02 00 00`，再把精确 SHA-256、文件大小和 RVA 加进 `src/main.cpp`，
同时更新 `docs/ROOT_CAUSE.md`。具体见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 许可

[MIT](LICENSE)。独立社区项目，与 OpenAI 无关联、未获其背书。
