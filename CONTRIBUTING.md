# Contributing

Thanks for testing! This project intentionally refuses to patch an unknown
`Skydive.exe`. A new build should only be added after checking its disassembly
around the WinHTTP calls and its exact hook-site bytes.

## Reporting a new Skydive build

Open an issue with:

- Windows version and build (`winver`; e.g. Windows 10 22H2, 19045.6466);
- Codex/Skydive package version (from the `WindowsApps\OpenAI.Codex_*` directory);
- `Skydive.exe` SHA-256 and file size;
- whether WinHTTP is direct or has a proxy (`netsh winhttp show proxy`);
- whether you use Clash/system proxy/TUN mode;
- output from `SkydiveWin10Fix.exe --status`, if it runs.

Do not attach proprietary OpenAI binaries, API tokens, account data, or any
personal proxy subscription contents.

## Code

Run `SkydiveWin10Fix.exe --self-test` to exercise the byte-validation,
`VirtualProtectEx`, write, and read-back path on a private buffer. The real
process path should be checked against a fresh Skydive instance on a test
account/machine before a release.
