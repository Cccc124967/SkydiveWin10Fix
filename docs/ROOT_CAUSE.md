# Root-cause notes (build 26.1218.6710.0 x64)

These are engineering notes from static and dynamic analysis of the locally
installed Skydive client. No OpenAI source code or binaries are redistributed
here.

## Observed failure

On the Windows 10 22H2 test machine, Skydive starts and shows:

> Couldn't connect to Skydive

The network was reachable in a browser through the Clash Verge system proxy, but
Skydive did not establish a connection.

## WinHTTP option 195

`Skydive.exe` (x64, image base `0x140000000`) imports `WINHTTP.dll`. Its call
sequence includes:

```asm
; around RVA 0x851B74
call    qword ptr [WINHTTP.dll!WinHttpOpen]
mov     rdi, rax
...
mov     edx, 0xC3           ; 195 = WINHTTP_OPTION_DISABLE_GLOBAL_POOLING
call    qword ptr [WINHTTP.dll!WinHttpSetOption]
test    eax, eax
je      0x140851EB1          ; failure path (RVA 0x851BCE, 0F 84 DD 02 00 00)
```

On the tested Windows 10 22H2 machine, `WinHttpSetOption(hSession, 195, &TRUE, 4)` returns
`FALSE` and `GetLastError()` is `12009` (`ERROR_WINHTTP_INVALID_OPTION`). The
code treats any failure as fatal before it reaches the connect/WebSocket stage.
The UI therefore reports a connection error that looks like a network outage.

The six-byte patch replaces that conditional jump with six `0x90` (NOP) bytes, so
the code continues without global connection pooling disabled. This is the
behavior of the older WinHTTP default. The workaround is an inference from
successful dynamic testing; it is not guaranteed to be semantically identical
in every network environment.

### Why a memory-only patch?

The official package lives under `WindowsApps` and is protected by MSIX package
identity. A copied `Skydive.exe` loses that identity and cannot simply be
started as a replacement. The tool therefore changes the original process's
private copy of the code page with:

- `OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION)`
- `ReadProcessMemory`, checking the exact original six bytes
- `VirtualProtectEx(..., PAGE_EXECUTE_READWRITE, ...)`
- `WriteProcessMemory` of six `NOP`s at module base + `0x851BCE`
- restore the old page protection and `FlushInstructionCache`

The patch disappears when Skydive exits. No file in `WindowsApps` is written.
The tool checks the on-disk `Skydive.exe` SHA-256 first and only supports hashes
listed in `src/main.cpp`.

## WinHTTP proxy is separate from the current-user proxy

Clash Verge's "system proxy" (and most browser settings) use WinINet's per-user
proxy configuration. `WinHttpOpen(..., WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, ...)`
uses the machine-wide WinHTTP default proxy, which is separate. On the test
machine it was Direct access. Importing the current-user setting fixes that:

```powershell
netsh winhttp import proxy source=ie
netsh winhttp show proxy
```

This is machine-wide and should be explained to the user. Reverting:

```powershell
netsh winhttp reset proxy
```

Only a static HTTP proxy can be imported this way. A SOCKS-only setup, a PAC-only
setup, or other tools may need their own configuration. **TUN mode was not
tested**: in the development environment it leaked DNS, so testing was done
with system proxy only and TUN off.

## Verified fingerprint

| Field | Value |
|---|---|
| Windows | 10 Pro 22H2, build 19045.6466, x64 |
| Package | OpenAI.Codex 26.1218.6710.0 x64 |
| `Skydive.exe` size | 13,895,984 bytes |
| `Skydive.exe` SHA-256 | `889A934F2D68CB5109C9BD70BC2DC812CD0B8C76342BD1E9E2C909FA94F7366A` |
| `Skydive.exe` RVA | `0x851BCE` |
| Original bytes | `0F 84 DD 02 00 00` |
| Patched bytes | `90 90 90 90 90 90` |
| Network path in verified test | Clash Verge system proxy `127.0.0.1:7897`, imported to WinHTTP, TUN off |

Other builds, Windows versions, proxy stacks, or TUN setups require independent
verification. The tool intentionally does not force-patch unknown binaries.

## What this does not do

- It does not bypass sign-in, account eligibility, subscription requirements,
  quotas, or payment.
- It does not disable TLS verification or modify network traffic.
- It does not modify or redistribute OpenAI's executables or UI assets.
- It does not fix an actually unreachable network or a missing proxy. After
  applying the memory patch, WinHTTP must still be able to reach the service.

If OpenAI changes this call to tolerate `ERROR_WINHTTP_INVALID_OPTION`, an
official fix would be preferable and this workaround should no longer be needed.
