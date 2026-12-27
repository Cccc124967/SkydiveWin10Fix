# SkydiveWin10Fix v0.1.0

First public prototype: an unofficial Windows 10 compatibility workaround for the
Skydive "Couldn't connect to Skydive" failure caused by an unsupported WinHTTP
option.

## What it does

- Verifies the running official `Skydive.exe` by its exact SHA-256 before touching
  process memory.
- Temporarily disables one failing `je` in the running process (no OpenAI files on
  disk are modified).
- Detects whether WinHTTP has no default proxy while the current user has one, and
  offers to import it with Windows' `netsh winhttp import proxy source=ie`.
- Includes `--status`, `--restore-proxy`, and `--self-test`.

## Verified scope

Tested successfully on **Windows 10 22H2 (19045.6466, x64)** with **OpenAI.Codex
26.1218.6710.0 x64** (`Skydive.exe` SHA-256
`889A934F2D68CB5109C9BD70BC2DC812CD0B8C76342BD1E9E2C909FA94F7366A`), using the
Clash Verge **system proxy** (`127.0.0.1:7897`) imported into WinHTTP.

**TUN mode was not tested. In the development environment, enabling TUN leaked
DNS, so TUN was disabled for all testing.** Results with TUN on, other proxy
clients, other Windows 10 builds, Windows 11, or other Skydive builds are unknown.

## Notes

- This is a temporary in-memory patch; run the tool again after relaunching
  Skydive.
- The tool is unsigned and may trigger SmartScreen or antivirus false positives.
  Build from source or compare against the SHA-256 published with the release.
- It is not a login, subscription, entitlement, quota, or TLS bypass. It only
  skips an unsupported optional WinHTTP connection-pool setting.
- Not affiliated with, endorsed by, or sponsored by OpenAI. No OpenAI binaries are
  included in this repository or release.
- This release supports one known executable hash and deliberately refuses other
  builds. See the README to report a new build.
