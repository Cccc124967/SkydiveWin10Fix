# SkydiveWin10Fix

[简体中文](README.zh-CN.md) · [Root-cause notes](docs/ROOT_CAUSE.md) · [Releases](../../releases)

An unofficial, open-source Windows 10 compatibility workaround for the Skydive
desktop feature's **"Couldn't connect to Skydive"** error.

> **Status: v0.2.0, verified for one exact Skydive build.**
> This is not an OpenAI product, is not endorsed by OpenAI, and does not bypass
> sign-in, subscriptions, quotas, payments, or TLS.

## Read this first: verified scope

| Environment | Status |
|---|---|
| Windows 10 22H2 x64 (19045.6466) | Tested |
| OpenAI.Codex **26.1218.6710.0 x64** | Tested |
| `Skydive.exe` size 13,895,984 bytes, SHA-256 `889A934F2D68CB5109C9BD70BC2DC812CD0B8C76342BD1E9E2C909FA94F7366A` | Tested |
| **Clash Verge system proxy** (`127.0.0.1:7897`) imported into WinHTTP, **TUN OFF** | **Tested working** |
| TUN mode | **Not tested. The development environment leaked DNS with TUN enabled, so all testing was done with TUN off.** |
| Other Skydive/Codex builds, other Windows 10 builds, Windows 11, SOCKS-only/PAC-only/other proxy tools | **Not tested. The tool refuses unknown Skydive hashes.** |

If your Skydive build differs, the tool will report `Unsupported Skydive build`
and change nothing. Please open a compatibility report with the requested details
rather than forcing the patch.

## The problem in one minute

On the verified Windows 10 build, Skydive calls:

```text
WinHttpOpen(...)
WinHttpSetOption(hSession, WINHTTP_OPTION_DISABLE_GLOBAL_POOLING (195), &TRUE, 4)
```

This Windows 10 WinHTTP returns `FALSE` with `12009`
(`ERROR_WINHTTP_INVALID_OPTION`) for option 195. Skydive treats that return value
as fatal: a conditional jump sends execution straight to its "Couldn't connect
to Skydive" path before it ever connects. The connection error therefore looks
like a network outage even though a browser works.

The tool disables that one conditional jump **in the running process's memory**.
It does not edit the installed executable and does not crack any account check.

There is usually a second, separate issue: Clash Verge's system proxy is a
current-user WinINet setting, while `WinHttpOpen` with `DEFAULT_PROXY` reads the
**machine-wide WinHTTP default proxy**. They are not the same setting. The tool
offers to import the current-user HTTP proxy using Windows' built-in:

```powershell
netsh winhttp import proxy source=ie
```

More details, including the exact offsets and bytes, are in
[docs/ROOT_CAUSE.md](docs/ROOT_CAUSE.md).

## Requirements

- Windows 10/11 x64;
- the official ChatGPT/Codex desktop app with Skydive already installed;
- an **already working HTTP proxy/VPN path** if your network needs one;
- ability to approve a UAC administrator prompt.

TUN mode is currently unsupported/unverified. If TUN leaks DNS for you, do not
use TUN for this workaround; use a system HTTP proxy with TUN off as in the
verified setup.

## Usage

### Option A: interactive (easiest)

**New in v0.2.0:** the default is now a small **guard**. You can launch it once
and then open, close, and reopen Skydive without rerunning it by hand.

1. Optionally start the ChatGPT desktop app and **Skydive** first. Leave it on
   `Couldn't connect to Skydive` for now. Any other status indicators on the
   Skydive UI can be ignored. Starting Skydive after the tool is fine too.
2. Download `SkydiveWin10Fix-v0.2.0-win-x64.exe` (or run a local build) and
   launch it. Approve the UAC prompt.
3. The tool checks WinHTTP proxy state, shows what it found, and waits for the
   official Skydive process. If WinHTTP is direct while your current-user system
   proxy is configured (for example `127.0.0.1:7897`), answer **Y** to import it
   into WinHTTP. The import is machine-wide; this guard remembers that it made
   the change and restores Direct on a clean exit.
4. When the verified Skydive process appears, the tool patches it and prints
   `result: patched OK`. Click **Retry** in Skydive. **Leave the console window
   open** — that window is the guard.
5. Close Skydive whenever you like. The guard stays alive, so the next time
   Skydive starts it automatically patches the new process too. The tool never
   modifies files on disk; each new process simply gets a fresh in-memory patch.
6. To stop guarding, press **Ctrl+C** in the guard window (preferred), close that
   console window, or sign out/shut down Windows. For Skydive processes this
   guard patched, it first writes back the original six bytes. A normal Skydive
   exit needs no write-back (the process memory is already gone). If the guard
   imported the WinHTTP proxy, it resets WinHTTP to Direct when it exits cleanly
   and prints `Guard ended cleanly. No OpenAI files were written.`

> The initial wait is 45 seconds by default. The guard loop itself has no time
> limit and polls once every 250 ms. If you have multiple verified Skydive
> processes, all of them are guarded.
>
> If the guard is force-killed, crashes, or the machine loses power, a live
> patched Skydive stays patched until that process exits. The bootstrap WinHTTP
> proxy import is a normal Windows setting and does not disappear on a crash;
> use `--restore-proxy` or `netsh winhttp reset proxy` if the guard did not get
> to clean it up. See [Limitations and recovery](#limitations-and-recovery).

### Option B: from an already-elevated PowerShell

```powershell
.\SkydiveWin10Fix.exe
```

This is the same guard mode. If you really prefer the old one-shot behavior
(patch once, exit immediately, and rerun manually for each new Skydive process):

```powershell
.\SkydiveWin10Fix.exe --once
```

### Diagnostics without changing anything

Run in an elevated terminal for the complete process view:

```powershell
.\SkydiveWin10Fix.exe --status
```

It prints:

- WinHTTP default proxy and current-user WinINet proxy;
- official Skydive process path and PID;
- on-disk `Skydive.exe` size and SHA-256 and whether it is in the known-build table;
- image base, hook-site address, the current six bytes, and whether they are
  original/patched/unexpected.

If run non-elevated, `--status` still works but may not be able to inspect an
elevated Skydive process and will say so.

### Undo the proxy change

A guard exit restores the bytes it patched and resets a WinHTTP proxy **it**
imported. One-shot mode (including `--once`) leaves the temporary memory patch
until Skydive exits, and leaves an imported WinHTTP proxy in place for later
runs. If a proxy was left behind, restore WinHTTP's default to Direct with:

```powershell
.\SkydiveWin10Fix.exe --restore-proxy
# or manually, as Administrator:
netsh winhttp reset proxy
```

`--restore-proxy` resets the machine-wide WinHTTP default proxy. If WinHTTP was
already configured before you used this tool, the fixer leaves it alone; do not
run the reset if another app or an administrator configured that proxy for you.

### Limitations and recovery

- **v0.2 guard verified scope:** the guard's patch/restore state machine is
  covered by `--self-test`, and the memory patch itself was proven live on the
  verified build. The full interactive Ctrl+C/console-close path was not
  exercised under a UAC elevation in the development harness; review the source
  and report any issue with the exact terminal used.
- **Normal exit:** stop the guard with Ctrl+C or close its console window. It
  restores only bytes it changed and skips processes that already exited.
- **Force-killed guard:** the next launch can still inspect Skydive. If Skydive
  is already `patched`, the new guard recognizes that state and keeps watching
  it without claiming ownership of that patch. A previously one-shot patched
  process stays patched until it exits.
- **PowerShell hook escape hatch:** the original manual `hook_original.ps1`
  prototype was only a development bootstrap; it is not shipped. Use the exe.
- **TUN reminder:** TUN was not tested and leaked DNS in the development
  environment. Use the verified Clash system-proxy + TUN-off path.

## Command-line reference

| Option | Meaning |
|---|---|
| no arguments | **Guard mode** (default): patch verified Skydive processes and keep watching |
| `--guard` | Explicit guard mode (same as default) |
| `--once` | Legacy one-shot: patch now, print result, exit; does not watch or restore |
| `--yes` | Answer yes to the proxy-import prompt (non-interactive use) |
| `--skip-proxy` | Memory patch only; do not read/change WinHTTP proxy |
| `--no-wait` | Do not wait for Skydive to be opened |
| `--wait SECONDS` | Wait up to N seconds for Skydive (default 45, range 0–3600) |
| `--status` | Read-only diagnostics; no memory or proxy writes |
| `--restore-proxy` | Reset machine-wide WinHTTP default proxy to Direct (asks first) |
| `--self-test` | Exercise patch, idempotence, refusal, and restore/no-op on a private buffer |
| `--version`, `--help` | Version / usage; never elevate for these |
| `--no-pause` | Never wait for Enter at the end of an interactive double-click |

Exit codes: `0` clean guard exit or every verified target patched/already
patched; `1` at least one target was refused/failed or cleanup failed; `2` no
official Skydive process found (for guard/one-shot); `64` bad command line.

## Safety and privacy

- **No OpenAI files are modified on disk.** The executable computes the hash of
  the installed file, reads it, and writes only to the target process's memory.
  Guard mode restores the original bytes on a clean stop; force-kill recovery is
  described above.
- **No OpenAI binaries or assets are included in this repository or release.**
- **No network traffic is intercepted or decrypted**, and no TLS/auth checks are
  disabled. The tool only skips one unsupported optional connection-pool flag.
- **Nothing is uploaded by this tool.** It performs no telemetry and contains no
  analytics.
- The WinHTTP proxy import changes a machine-wide Windows setting using `netsh`.
  The tool asks first and never overwrites an existing named WinHTTP proxy
  automatically. The memory patch is per-process; guard mode restores it on a
  clean stop, with force-kill recovery described above.
- Because the tool requests administrator rights and opens another process's
  memory for writing, Windows Defender/SmartScreen or endpoint security may warn
  about it. That is expected for a process-memory patcher. Build from the
  included source if you prefer, and verify the SHA-256 of downloaded releases.
- This is a community workaround. Modifying a third-party client may be
  restricted by its EULA or local law. Use at your own discretion; no warranty.
  An official OpenAI fix is preferable if one becomes available.

## Build from source

Requirements: Visual Studio 2022+ with the Desktop C++ workload and CMake 3.20+.

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release --parallel
.\build\Release\SkydiveWin10Fix.exe --version
.\build\Release\SkydiveWin10Fix.exe --self-test
```

The project links the MSVC runtime statically, producing one standalone
`SkydiveWin10Fix.exe` (about 350 KB in local Release builds).

Local verification notes: `--self-test` passed for first patch, idempotent
second patch, refusal on unexpected bytes, restore to original bytes, no-op when
already original, re-patch, and refusal to restore unexpected bytes. The
underlying procedure was proven end-to-end on the verified machine with a
PowerShell prototype that called the same Win32 memory APIs, after which
Skydive showed its `Control computer` bar and accepted input.

## Adding support for another Skydive build

Do not bypass the hash check. To add a build, disassemble its `Skydive.exe`,
confirm the `WinHttpSetOption(..., 195, ...)` return check and the six bytes
`0F 84 DD 02 00 00` at the hook site, then add the build's exact SHA-256, size
and RVA in `src/main.cpp` (and document it in `docs/ROOT_CAUSE.md`). See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). This is an independent community project and is not affiliated
with or endorsed by OpenAI.
