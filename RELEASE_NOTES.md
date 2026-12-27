# SkydiveWin10Fix v0.2.0

An unofficial Windows 10 compatibility workaround for the Skydive
"Couldn't connect to Skydive" failure caused by an unsupported WinHTTP option.
**v0.2.0 adds the hands-off guard mode**: launch it once, leave the tool console
open, and open/close/reopen Skydive freely.

## New in v0.2.0

- **Guard mode is now the default.** It patches verified Skydive processes as
  they appear and keeps watching for relaunches. The old one-shot behavior is
  still available with `--once`.
- **Clean restore before exit.** On Ctrl+C, closing the guard console, or
  logoff/shutdown, the guard writes the original six bytes back into every live
  Skydive process it patched. Already-exited processes are left alone.
- **Automatic proxy rollback.** If the guard imported your current-user proxy
  into WinHTTP itself, it resets WinHTTP to Direct on a clean exit. A proxy that
  was already configured by someone else is never overwritten or reset by the
  guard.
- **Reattach-friendly.** A newly started guard recognizes a Skydive process that
  is already patched and watches it without claiming ownership of the previous
  patch.
- Expanded `--self-test` covers first patch, idempotent second patch, unexpected
  bytes refusal, restore to original bytes, no-op when already original,
  re-patch, and refusal to restore unexpected bytes.

If the guard itself is force-killed or crashes, the in-memory patch remains
until Skydive exits (normal process lifetime), and an imported WinHTTP proxy is
a persistent Windows setting. Restart the guard to reattach, or use
`--restore-proxy` / `netsh winhttp reset proxy` when appropriate. See the README
for recovery and the limits of what was tested.

## What it does

- Verifies the running official `Skydive.exe` by its exact SHA-256 before touching
  process memory.
- Temporarily disables one failing `je` in the running process (no OpenAI files on
  disk are modified); guard mode restores it on a clean exit.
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

- With v0.2.0 you can leave the guard running once and relaunch Skydive without
  rerunning the tool manually. Stop guarding with Ctrl+C or by closing its
  console window.
- The tool is unsigned and may trigger SmartScreen or antivirus false positives.
  Build from source or compare against the SHA-256 published with the release.
- It is not a login, subscription, entitlement, quota, or TLS bypass. It only
  skips an unsupported optional WinHTTP connection-pool setting.
- Not affiliated with, endorsed by, or sponsored by OpenAI. No OpenAI binaries are
  included in this repository or release.
- This release supports one known executable hash and deliberately refuses other
  builds. See the README to report a new build.
