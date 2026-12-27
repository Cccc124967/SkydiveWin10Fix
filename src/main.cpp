// SkydiveWin10Fix - unofficial compatibility workaround for Skydive on Windows 10.
// SPDX-License-Identifier: MIT
//
// This program changes only the in-memory code of a verified Skydive process.
// It never writes to the installed WindowsApps package. WinHTTP proxy changes,
// when the user explicitly agrees to them, are delegated to Windows' own netsh.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <shellapi.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cwctype>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shell32.lib")

namespace {

constexpr wchar_t kVersion[] = L"0.1.0";
constexpr uintptr_t kHookRva = 0x851BCE;
constexpr std::array<BYTE, 6> kExpectedBytes = {0x0F, 0x84, 0xDD, 0x02, 0x00, 0x00};
constexpr std::array<BYTE, 6> kPatchedBytes = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
constexpr DWORD kAccess = PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                         PROCESS_QUERY_INFORMATION;

struct KnownBuild {
    const wchar_t* label;
    const wchar_t* sha256;
    ULONGLONG size;
    uintptr_t rva;
};

// Add new, exact builds here only after verifying their disassembly and bytes.
constexpr KnownBuild kKnownBuilds[] = {
    {L"OpenAI.Codex 26.1218.6710.0 (x64) / Skydive.exe 2026-12-24",
     L"889A934F2D68CB5109C9BD70BC2DC812CD0B8C76342BD1E9E2C909FA94F7366A",
     13895984ULL, kHookRva},
};

std::wstring lowerAscii(std::wstring s) {
    for (wchar_t& c : s) c = static_cast<wchar_t>(std::towlower(c));
    return s;
}

std::wstring trimCopy(std::wstring s) {
    auto notSpace = [](wchar_t c) { return !std::iswspace(c); };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), notSpace));
    s.erase(std::find_if(s.rbegin(), s.rend(), notSpace).base(), s.end());
    return s;
}

std::wstring hexBytes(const BYTE* bytes, size_t count) {
    static constexpr wchar_t digits[] = L"0123456789ABCDEF";
    std::wstring out;
    out.reserve(count * 2);
    for (size_t i = 0; i < count; ++i) {
        out.push_back(digits[(bytes[i] >> 4) & 0xF]);
        out.push_back(digits[bytes[i] & 0xF]);
    }
    return out;
}

std::wstring hexValue(uintptr_t value) {
    std::wstringstream ss;
    ss << L"0x" << std::uppercase << std::hex << static_cast<unsigned long long>(value);
    return ss.str();
}

std::wstring winErrorMessage(DWORD code) {
    wchar_t* buffer = nullptr;
    const DWORD n = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
        reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    std::wstring message;
    if (n != 0 && buffer != nullptr) {
        message = trimCopy(std::wstring(buffer, n));
        LocalFree(buffer);
    }
    if (message.empty()) message = L"unknown error";
    std::wstringstream ss;
    ss << L"[" << code << L"] " << message;
    return ss.str();
}

bool isElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    const BOOL ok = GetTokenInformation(token, TokenElevation, &elevation,
                                       sizeof(elevation), &size);
    CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
}

std::wstring quoteArg(const std::wstring& arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\"") == std::wstring::npos) return arg;
    std::wstring out = L"\"";
    size_t backslashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++backslashes;
        } else {
            if (c == L'"') {
                out.append(backslashes * 2 + 1, L'\\');
            } else {
                out.append(backslashes, L'\\');
            }
            backslashes = 0;
        }
        out.push_back(c);
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

// Re-launch ourselves through UAC. The new elevated console waits for the user
// just like the original one would have; this process exits immediately.
bool relaunchElevated(int argc, wchar_t** argv) {
    wchar_t self[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, self, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        std::wcout << L"Cannot locate this executable for elevation.\n";
        return false;
    }
    std::wstring args;
    for (int i = 1; i < argc; ++i) {
        if (!args.empty()) args.push_back(L' ');
        args += quoteArg(argv[i]);
    }
    const HINSTANCE result = ShellExecuteW(nullptr, L"runas", self, args.c_str(),
                                          nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(result) <= 32) {
        std::wcout << L"Elevation was cancelled or could not be started (ShellExecute="
                   << reinterpret_cast<INT_PTR>(result) << L").\n"
                   << L"Right-click the executable or terminal and choose "
                      L"\"Run as administrator\".\n";
        return false;
    }
    return true;
}

struct WinHttpProxy {
    DWORD access = WINHTTP_ACCESS_TYPE_NO_PROXY;
    std::wstring proxy;
    std::wstring bypass;
};

bool readWinHttpProxy(WinHttpProxy& out, DWORD& err) {
    WINHTTP_PROXY_INFO info{};
    if (!WinHttpGetDefaultProxyConfiguration(&info)) {
        err = GetLastError();
        return false;
    }
    out = {};
    out.access = info.dwAccessType;
    if (info.lpszProxy) out.proxy = info.lpszProxy;
    if (info.lpszProxyBypass) out.bypass = info.lpszProxyBypass;
    if (info.lpszProxy) GlobalFree(info.lpszProxy);
    if (info.lpszProxyBypass) GlobalFree(info.lpszProxyBypass);
    return true;
}

struct UserProxy {
    bool configured = false;
    std::wstring proxy;
    std::wstring bypass;
    std::wstring pacUrl;
    bool autoDetect = false;
};

bool readUserProxy(UserProxy& out, DWORD& err) {
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG cfg{};
    if (!WinHttpGetIEProxyConfigForCurrentUser(&cfg)) {
        err = GetLastError();
        return false;
    }
    out = {};
    out.autoDetect = cfg.fAutoDetect != 0;
    if (cfg.lpszProxy) out.proxy = cfg.lpszProxy;
    if (cfg.lpszProxyBypass) out.bypass = cfg.lpszProxyBypass;
    if (cfg.lpszAutoConfigUrl) out.pacUrl = cfg.lpszAutoConfigUrl;
    out.configured = !out.proxy.empty();
    if (cfg.lpszProxy) GlobalFree(cfg.lpszProxy);
    if (cfg.lpszProxyBypass) GlobalFree(cfg.lpszProxyBypass);
    if (cfg.lpszAutoConfigUrl) GlobalFree(cfg.lpszAutoConfigUrl);
    return true;
}

std::wstring describeWinHttp(const WinHttpProxy& p) {
    if (p.access == WINHTTP_ACCESS_TYPE_NAMED_PROXY && !p.proxy.empty()) {
        return L"named proxy: " + p.proxy;
    }
    if (p.access == WINHTTP_ACCESS_TYPE_NO_PROXY) return L"direct (no proxy)";
    std::wstringstream ss;
    ss << L"configuration type " << p.access;
    return ss.str();
}

// Delegate the machine-wide WinHTTP default-proxy import/reset to Windows' own
// netsh implementation. The caller always asks the user first.
int runNetsh(const std::wstring& tail, std::wstring& error) {
    wchar_t systemDir[MAX_PATH]{};
    if (GetSystemDirectoryW(systemDir, MAX_PATH) == 0) {
        error = L"GetSystemDirectoryW failed: " + winErrorMessage(GetLastError());
        return -1;
    }
    std::wstring exe = std::wstring(systemDir) + L"\\netsh.exe";
    std::wstring mutableCmd = L"netsh.exe " + tail;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> cmd(mutableCmd.begin(), mutableCmd.end());
    cmd.push_back(L'\0');
    if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE, 0, nullptr,
                        nullptr, &si, &pi)) {
        error = L"Could not run netsh.exe: " + winErrorMessage(GetLastError());
        return -1;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

bool askYesNo(const std::wstring& question, bool yesToAll) {
    std::wcout << question;
    if (yesToAll) {
        std::wcout << L" [Y/n] y (--yes)\n";
        return true;
    }
    std::wcout << L" [Y/n] ";
    std::wcout.flush();
    std::wstring answer;
    if (!std::getline(std::wcin, answer)) return false;
    answer = lowerAscii(trimCopy(answer));
    return answer.empty() || answer == L"y" || answer == L"yes";
}

bool sha256File(const std::wstring& path, std::array<BYTE, 32>& digest,
                ULONGLONG& fileSize, DWORD& err) {
    err = 0;
    fileSize = 0;
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    HANDLE file = INVALID_HANDLE_VALUE;
    std::vector<BYTE> hashObject;
    auto cleanup = [&]() {
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    };
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (!BCRYPT_SUCCESS(st)) {
        err = static_cast<DWORD>(st);
        cleanup();
        return false;
    }
    DWORD objectLength = 0, got = 0;
    st = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
                           reinterpret_cast<PUCHAR>(&objectLength),
                           sizeof(objectLength), &got, 0);
    if (!BCRYPT_SUCCESS(st)) {
        err = static_cast<DWORD>(st);
        cleanup();
        return false;
    }
    hashObject.resize(objectLength);
    st = BCryptCreateHash(alg, &hash, hashObject.data(), objectLength, nullptr, 0, 0);
    if (!BCRYPT_SUCCESS(st)) {
        err = static_cast<DWORD>(st);
        cleanup();
        return false;
    }
    file = CreateFileW(path.c_str(), GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        cleanup();
        return false;
    }
    std::vector<BYTE> buffer(1024 * 1024);
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read,
                      nullptr)) {
            err = GetLastError();
            cleanup();
            return false;
        }
        if (read == 0) break;
        fileSize += read;
        st = BCryptHashData(hash, buffer.data(), read, 0);
        if (!BCRYPT_SUCCESS(st)) {
            err = static_cast<DWORD>(st);
            cleanup();
            return false;
        }
    }
    st = BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0);
    if (!BCRYPT_SUCCESS(st)) {
        err = static_cast<DWORD>(st);
        cleanup();
        return false;
    }
    cleanup();
    return true;
}

bool isOfficialSkydivePath(const std::wstring& path) {
    const std::wstring lower = lowerAscii(path);
    const std::wstring suffix = L"\\app\\resources\\skydive\\skydive.exe";
    if (lower.size() < suffix.size() ||
        lower.compare(lower.size() - suffix.size(), suffix.size(), suffix) != 0)
        return false;
    return lower.find(L"\\windowsapps\\openai.codex_") != std::wstring::npos;
}

std::wstring processPath(DWORD pid) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return {};
    wchar_t buffer[32768]{};
    DWORD size = static_cast<DWORD>(std::size(buffer));
    std::wstring path;
    if (QueryFullProcessImageNameW(process, 0, buffer, &size)) path.assign(buffer, size);
    CloseHandle(process);
    return path;
}

struct Target {
    DWORD pid = 0;
    std::wstring path;
    std::wstring tempPath;
};

std::vector<Target> findOfficialSkydiveProcesses() {
    std::vector<Target> targets;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return targets;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, L"Skydive.exe") != 0) continue;
            std::wstring path = processPath(entry.th32ProcessID);
            if (!path.empty() && isOfficialSkydivePath(path)) {
                Target t;
                t.pid = entry.th32ProcessID;
                t.path = std::move(path);
                // Some WSM builds expose the WindowsApps path through a null
                // character; keep both forms for diagnostics only.
                t.tempPath = t.path;
                if (auto nul = t.tempPath.find(L'\0'); nul != std::wstring::npos)
                    t.tempPath.resize(nul);
                targets.push_back(std::move(t));
            }
        } while (Process32NextW(snap, &entry));
    }
    CloseHandle(snap);
    return targets;
}

const KnownBuild* matchKnownBuild(const std::wstring& hashHex, ULONGLONG size) {
    for (const KnownBuild& b : kKnownBuilds) {
        if (size == b.size && _wcsicmp(hashHex.c_str(), b.sha256) == 0) return &b;
    }
    return nullptr;
}

uintptr_t mainModuleBase(HANDLE process, DWORD& err) {
    HMODULE modules[16]{};
    DWORD needed = 0;
    if (!EnumProcessModulesEx(process, modules, sizeof(modules), &needed,
                              LIST_MODULES_64BIT)) {
        err = GetLastError();
        return 0;
    }
    if (needed < sizeof(HMODULE) || modules[0] == nullptr) {
        err = ERROR_MOD_NOT_FOUND;
        return 0;
    }
    return reinterpret_cast<uintptr_t>(modules[0]);
}

bool readRemote(HANDLE process, uintptr_t address, void* buffer, SIZE_T size,
                std::wstring& error) {
    SIZE_T got = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), buffer, size,
                           &got) ||
        got != size) {
        const DWORD err = GetLastError();
        error = L"ReadProcessMemory failed: " + winErrorMessage(err);
        return false;
    }
    return true;
}

enum class PatchStatus { PatchedNow, AlreadyPatched, Error };

struct PatchOutcome {
    PatchStatus status = PatchStatus::Error;
    uintptr_t base = 0;
    uintptr_t address = 0;
    std::wstring message;
};

// Shared by the real process patch and --self-test. `expected` is always checked
// before a write; an unrecognised byte pattern is never modified.
PatchOutcome patchAtAddress(HANDLE process, uintptr_t base, uintptr_t rva) {
    PatchOutcome out;
    out.base = base;
    out.address = base + rva;
    std::array<BYTE, 6> before{};
    if (!readRemote(process, out.address, before.data(), before.size(), out.message))
        return out;
    if (before == kPatchedBytes) {
        out.status = PatchStatus::AlreadyPatched;
        out.message = L"already patched in this process";
        return out;
    }
    if (before != kExpectedBytes) {
        out.message = L"unexpected bytes at hook site: " + hexBytes(before.data(), before.size()) +
                      L" (expected " + hexBytes(kExpectedBytes.data(), kExpectedBytes.size()) +
                      L"); refusing to write";
        return out;
    }
    DWORD oldProtect = 0;
    if (!VirtualProtectEx(process, reinterpret_cast<LPVOID>(out.address), 6,
                          PAGE_EXECUTE_READWRITE, &oldProtect)) {
        out.message = L"VirtualProtectEx failed: " + winErrorMessage(GetLastError());
        return out;
    }
    SIZE_T written = 0;
    const BOOL wrote =
        WriteProcessMemory(process, reinterpret_cast<LPVOID>(out.address),
                           kPatchedBytes.data(), 6, &written);
    const DWORD writeError = wrote ? 0 : GetLastError();
    DWORD ignored = 0;
    const BOOL restored =
        VirtualProtectEx(process, reinterpret_cast<LPVOID>(out.address), 6, oldProtect,
                         &ignored);
    if (!wrote || written != 6) {
        out.message = L"WriteProcessMemory failed: " + winErrorMessage(writeError);
        return out;
    }
    FlushInstructionCache(process, reinterpret_cast<LPCVOID>(out.address), 6);
    std::array<BYTE, 6> after{};
    std::wstring readError;
    if (!readRemote(process, out.address, after.data(), after.size(), readError) ||
        after != kPatchedBytes) {
        out.message = L"patch written but read-back verification failed: " + readError;
        return out;
    }
    out.status = PatchStatus::PatchedNow;
    out.message = L"patched OK (6-byte conditional jump disabled)";
    if (!restored) {
        out.message += L"; warning: could not restore page protection: " +
                       winErrorMessage(GetLastError());
    }
    return out;
}

int commandStatus() {
    WinHttpProxy wh;
    DWORD err = 0;
    std::wcout << L"WinHTTP default proxy: ";
    if (readWinHttpProxy(wh, err)) {
        std::wcout << describeWinHttp(wh) << L"\n";
        if (!wh.bypass.empty()) std::wcout << L"  bypass: " << wh.bypass << L"\n";
    } else {
        std::wcout << L"could not read (" << winErrorMessage(err) << L")\n";
    }
    UserProxy ie;
    std::wcout << L"Current-user WinINet proxy: ";
    if (readUserProxy(ie, err)) {
        if (ie.proxy.empty()) {
            std::wcout << L"none";
            if (ie.autoDetect) std::wcout << L" (AutoDetect enabled)";
            if (!ie.pacUrl.empty()) std::wcout << L", PAC URL: " << ie.pacUrl;
            std::wcout << L"\n";
        } else {
            std::wcout << ie.proxy << L"\n";
            if (!ie.bypass.empty()) std::wcout << L"  bypass: " << ie.bypass << L"\n";
        }
    } else {
        std::wcout << L"could not read (" << winErrorMessage(err) << L")\n";
    }
    const std::vector<Target> targets = findOfficialSkydiveProcesses();
    if (targets.empty()) {
        std::wcout << L"Running official Skydive processes: none\n"
                   << L"Open Skydive from the ChatGPT desktop app, then run this command again.\n";
        return 0;
    }
    for (const Target& t : targets) {
        std::wcout << L"\nOfficial Skydive process: PID " << t.pid << L"\n  "
                   << t.tempPath << L"\n";
        std::array<BYTE, 32> digest{};
        ULONGLONG size = 0;
        const bool hashed = sha256File(t.tempPath, digest, size, err);
        const KnownBuild* build = nullptr;
        if (hashed) {
            const std::wstring h = hexBytes(digest.data(), digest.size());
            build = matchKnownBuild(h, size);
            std::wcout << L"  size:   " << size << L"\n  sha256: " << h << L"\n";
            if (build) {
                std::wcout << L"  build:  SUPPORTED - " << build->label << L"\n";
            } else {
                std::wcout << L"  build:  NOT IN THE KNOWN-BUILD TABLE (will not patch)\n";
            }
        } else {
            std::wcout << L"  sha256: unavailable: " << winErrorMessage(err) << L"\n";
        }
        HANDLE process = OpenProcess(kAccess, FALSE, t.pid);
        if (!process) {
            std::wcout << L"  memory: cannot inspect without a higher-integrity process: "
                       << winErrorMessage(GetLastError()) << L"\n";
            continue;
        }
        DWORD moduleError = 0;
        const uintptr_t base = mainModuleBase(process, moduleError);
        if (!base) {
            std::wcout << L"  memory: module base unavailable: " << winErrorMessage(moduleError)
                       << L"\n";
            CloseHandle(process);
            continue;
        }
        const uintptr_t rva = build ? build->rva : kHookRva;
        std::array<BYTE, 6> bytes{};
        std::wstring memoryError;
        if (!readRemote(process, base + rva, bytes.data(), bytes.size(), memoryError)) {
            std::wcout << L"  memory: " << memoryError << L"\n";
        } else {
            std::wcout << L"  image base: " << hexValue(base) << L", hook site: "
                       << hexValue(base + rva) << L"\n  bytes:  " << hexBytes(bytes.data(), bytes.size());
            if (bytes == kExpectedBytes)
                std::wcout << L" (original failure branch; eligible for patch)\n";
            else if (bytes == kPatchedBytes)
                std::wcout << L" (ALREADY PATCHED in this process; temporary)\n";
            else
                std::wcout << L" (unexpected - will not be modified)\n";
        }
        CloseHandle(process);
    }
    return 0;
}

int commandRestoreProxy(bool assumeYes) {
    WinHttpProxy before;
    DWORD err = 0;
    if (readWinHttpProxy(before, err))
        std::wcout << L"Current WinHTTP default proxy: " << describeWinHttp(before) << L"\n";
    if (!assumeYes) {
        std::wcout << L"\nThis resets the machine-wide WinHTTP default proxy to Direct access.\n"
                   << L"It may also remove a WinHTTP proxy that was configured by your "
                      L"network administrator or another tool.\n";
        if (!askYesNo(L"Reset WinHTTP default proxy to Direct now?", false)) {
            std::wcout << L"Cancelled. Nothing changed.\n";
            return 1;
        }
    }
    std::wstring error;
    const int code = runNetsh(L"winhttp reset proxy", error);
    if (code != 0) {
        std::wcout << L"netsh failed (exit " << code << L"). " << error << L"\n";
        std::wcout << L"You can also run manually as Administrator: netsh winhttp reset proxy\n";
        return 1;
    }
    if (readWinHttpProxy(before, err) &&
        before.access == WINHTTP_ACCESS_TYPE_NO_PROXY) {
        std::wcout << L"WinHTTP default proxy is now Direct. Other proxy settings were not changed.\n";
        return 0;
    }
    std::wcout << L"netsh finished, but WinHTTP does not report Direct. Run: netsh winhttp show proxy\n";
    return 1;
}

int commandFix(bool assumeYes, bool skipProxy, int waitSeconds, bool pauseAtEnd) {
    std::wcout << L"SkydiveWin10Fix " << kVersion
               << L" - unofficial Windows 10 compatibility workaround\n";
    if (!skipProxy) {
        std::wcout << L"\n[Proxy] Checking the WinHTTP default proxy...\n";
        WinHttpProxy wh;
        DWORD err = 0;
        if (!readWinHttpProxy(wh, err)) {
            std::wcout << L"  Could not read WinHTTP configuration: " << winErrorMessage(err) << L"\n";
        } else if (wh.access == WINHTTP_ACCESS_TYPE_NAMED_PROXY && !wh.proxy.empty()) {
            std::wcout << L"  WinHTTP already uses: " << wh.proxy << L" - leaving it alone.\n";
        } else {
            std::wcout << L"  WinHTTP is " << describeWinHttp(wh) << L".\n";
            UserProxy ie;
            if (readUserProxy(ie, err)) {
                if (ie.configured) {
                    std::wcout << L"  Your current-user WinINet proxy is: " << ie.proxy << L"\n";
                    std::wcout << L"  WinHTTP does not automatically inherit that setting.\n";
                    if (askYesNo(L"Import the current-user proxy into WinHTTP for this fix?", assumeYes)) {
                        std::wstring netshError;
                        const int code = runNetsh(L"winhttp import proxy source=ie", netshError);
                        if (code == 0 && readWinHttpProxy(wh, err) &&
                            wh.access == WINHTTP_ACCESS_TYPE_NAMED_PROXY && !wh.proxy.empty()) {
                            std::wcout << L"  Imported. WinHTTP now uses: " << wh.proxy << L"\n";
                        } else {
                            std::wcout << L"  Import did not succeed (netsh exit " << code << L"). "
                                       << netshError << L"\n"
                                       << L"  Configure a working WinHTTP proxy, or see README for manual steps.\n";
                        }
                    } else {
                        std::wcout << L"  Skipped proxy import. If Skydive later times out, rerun without --skip-proxy.\n";
                    }
                } else {
                    std::wcout << L"  No static current-user HTTP proxy was found";
                    if (ie.autoDetect) std::wcout << L" (WinINet AutoDetect is on)";
                    if (!ie.pacUrl.empty()) std::wcout << L" (PAC: " << ie.pacUrl << L")";
                    std::wcout << L".\n  Continuing with the memory patch only. Configure a proxy/VPN "
                                  L"if Skydive cannot reach its servers.\n";
                }
            } else {
                std::wcout << L"  Could not read WinINet proxy: " << winErrorMessage(err) << L"\n";
            }
            std::wcout << L"  Note: WinHTTP settings are machine-wide. Undo with "
                          L"SkydiveWin10Fix.exe --restore-proxy.\n";
        }
    } else {
        std::wcout << L"\n[Proxy] Skipped (--skip-proxy).\n";
    }

    std::wcout << L"\n[Target] Looking for an already-running official Skydive process...\n";
    std::vector<Target> targets = findOfficialSkydiveProcesses();
    if (targets.empty() && waitSeconds > 0) {
        std::wcout << L"  Not running. Open Skydive from ChatGPT and leave it on the "
                      L"\"Couldn't connect to Skydive\" message.\n"
                   << L"  Waiting up to " << waitSeconds << L" seconds...\n";
        const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(waitSeconds) * 1000;
        while (targets.empty() && GetTickCount64() < deadline) {
            Sleep(250);
            targets = findOfficialSkydiveProcesses();
        }
    }
    if (targets.empty()) {
        std::wcout << L"No running official OpenAI Codex/Skydive process was found.\n"
                   << L"Open Skydive first, then run this tool again. Nothing was changed.\n";
        return 2;
    }

    int good = 0, bad = 0;
    for (const Target& t : targets) {
        std::wcout << L"\n[Target] PID " << t.pid << L"\n  " << t.tempPath << L"\n";
        std::array<BYTE, 32> digest{};
        ULONGLONG size = 0;
        DWORD err = 0;
        if (!sha256File(t.tempPath, digest, size, err)) {
            std::wcout << L"  Cannot hash installed executable: " << winErrorMessage(err)
                       << L". Refusing to patch.\n";
            ++bad;
            continue;
        }
        const std::wstring hash = hexBytes(digest.data(), digest.size());
        const KnownBuild* build = matchKnownBuild(hash, size);
        if (!build) {
            std::wcout << L"  Unsupported Skydive build. No bytes were changed.\n"
                       << L"  size:   " << size << L"\n  sha256: " << hash << L"\n"
                       << L"  Please report this version/hash in a GitHub issue; the fix author "
                          L"must verify its disassembly before adding support.\n";
            ++bad;
            continue;
        }
        std::wcout << L"  Verified build: " << build->label << L"\n";
        HANDLE process = OpenProcess(kAccess, FALSE, t.pid);
        if (!process) {
            std::wcout << L"  OpenProcess failed: " << winErrorMessage(GetLastError())
                       << L". Run this tool as Administrator.\n";
            ++bad;
            continue;
        }
        DWORD moduleError = 0;
        const uintptr_t base = mainModuleBase(process, moduleError);
        if (!base) {
            std::wcout << L"  Could not find Skydive.exe main module: "
                       << winErrorMessage(moduleError) << L"\n";
            CloseHandle(process);
            ++bad;
            continue;
        }
        const PatchOutcome outcome = patchAtAddress(process, base, build->rva);
        CloseHandle(process);
        std::wcout << L"  image base: " << hexValue(outcome.base) << L"\n"
                   << L"  hook site:  " << hexValue(outcome.address) << L"\n"
                   << L"  result:     " << outcome.message << L"\n";
        if (outcome.status == PatchStatus::Error) ++bad;
        else ++good;
    }
    if (good > 0) {
        std::wcout << L"\nDone for " << good << L" process(es). No OpenAI files were written.\n"
                   << L"Now click \"Retry\" in Skydive. The patch lives only in this Skydive "
                      L"process; relaunch it and run this tool again after closing Skydive.\n";
    }
    if (bad > 0) {
        std::wcout << L"\n" << bad << L" process(es) were not patched; review the messages above.\n";
    }
    if (pauseAtEnd) {
        DWORD consolePids[4]{};
        const DWORD n = GetConsoleProcessList(consolePids, 4);
        if (n <= 1) {
            std::wcout << L"\nPress Enter to close...";
            std::wcout.flush();
            std::wstring ignored;
            std::getline(std::wcin, ignored);
        }
    }
    return bad == 0 && good > 0 ? 0 : 1;
}

// Exercises the same byte validation / protection / write path against a buffer
// owned by this process, without touching any running OpenAI process.
int commandSelfTest() {
    constexpr SIZE_T allocSize = 4096;
    BYTE* memory = static_cast<BYTE*>(
        VirtualAlloc(nullptr, allocSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!memory) {
        std::wcout << L"Self-test: VirtualAlloc failed: " << winErrorMessage(GetLastError()) << L"\n";
        return 1;
    }
    std::copy(kExpectedBytes.begin(), kExpectedBytes.end(), memory);
    const uintptr_t base = reinterpret_cast<uintptr_t>(memory);
    const PatchOutcome first = patchAtAddress(GetCurrentProcess(), base, 0);
    const bool firstOk = first.status == PatchStatus::PatchedNow &&
                         std::equal(kPatchedBytes.begin(), kPatchedBytes.end(), memory);
    const PatchOutcome second = patchAtAddress(GetCurrentProcess(), base, 0);
    const bool secondOk = second.status == PatchStatus::AlreadyPatched;
    // An unrecognised pattern must be left byte-for-byte intact.
    memory[0] = 0xAA;
    const PatchOutcome invalid = patchAtAddress(GetCurrentProcess(), base, 0);
    const bool invalidOk = invalid.status == PatchStatus::Error && memory[0] == 0xAA;
    VirtualFree(memory, 0, MEM_RELEASE);
    std::wcout << L"Self-test first patch: " << first.message << L"\n"
               << L"Self-test second patch: " << second.message << L"\n"
               << L"Self-test invalid bytes refused: " << invalid.message << L"\n";
    if (!firstOk || !secondOk || !invalidOk) {
        std::wcout << L"SELF-TEST FAILED\n";
        return 1;
    }
    std::wcout << L"SELF-TEST PASSED\n";
    return 0;
}

void printUsage() {
    std::wcout
        << L"SkydiveWin10Fix " << kVersion << L"\n"
        << L"Unofficial compatibility workaround for Skydive on Windows 10. Not affiliated with OpenAI.\n\n"
        << L"USAGE:\n"
        << L"  SkydiveWin10Fix.exe [fix options]\n"
        << L"  SkydiveWin10Fix.exe --status\n"
        << L"  SkydiveWin10Fix.exe --restore-proxy [--yes]\n"
        << L"  SkydiveWin10Fix.exe --self-test\n"
        << L"  SkydiveWin10Fix.exe --version | --help\n\n"
        << L"FIX (default):\n"
        << L"  Open Skydive from ChatGPT first and leave it on \"Couldn't connect to Skydive\".\n"
        << L"  The tool verifies the installed executable's SHA-256, disables one failing\n"
        << L"  conditional jump in that process's memory, and offers to import the\n"
        << L"  current-user proxy into the machine-wide WinHTTP default configuration.\n\n"
        << L"OPTIONS:\n"
        << L"  --yes           Answer yes to proxy prompts (non-interactive / CI).\n"
        << L"  --skip-proxy    Patch memory only; do not inspect or change WinHTTP proxy.\n"
        << L"  --no-wait       Do not wait for Skydive to be opened; fail if it is not running.\n"
        << L"  --wait SECONDS  Seconds to wait for the official Skydive process (default 45).\n"
        << L"  --status        Read-only diagnostics: proxy state, running process, build hash,\n"
        << L"                  hook-site bytes. No changes.\n"
        << L"  --restore-proxy Reset the machine-wide WinHTTP default proxy to Direct access.\n"
        << L"  --self-test     Test the patch routine on a private buffer in this process.\n"
        << L"  --no-pause      Never pause before exiting (pause is only for bare double-click).\n\n"
        << L"NOTES:\n"
        << L"  * Requires Windows 10/11 x64 and Administrator elevation for --fix/--status.\n"
        << L"  * The process-memory patch is temporary and disappears when Skydive exits.\n"
        << L"  * No files in WindowsApps are modified. No OpenAI files are bundled or redistributed.\n"
        << L"  * Verified only with Codex 26.1218.6710.0 x64, Windows 10 22H2, Clash Verge\n"
        << L"    system proxy, TUN disabled. Other Skydive builds are refused by SHA-256.\n"
        << L"  * TUN mode is not tested; the development environment leaked DNS with TUN on.\n";
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    bool status = false, restore = false, assumeYes = false, skipProxy = false;
    bool selfTest = false, noWait = false, noPause = false;
    int waitSeconds = 45;
    for (int i = 1; i < argc; ++i) {
        const std::wstring arg = argv[i];
        if (arg == L"--help" || arg == L"-h" || arg == L"/?") {
            printUsage();
            return 0;
        } else if (arg == L"--version") {
            std::wcout << L"SkydiveWin10Fix " << kVersion << L"\n";
            return 0;
        } else if (arg == L"--status") {
            status = true;
        } else if (arg == L"--restore-proxy") {
            restore = true;
        } else if (arg == L"--self-test") {
            selfTest = true;
        } else if (arg == L"--yes" || arg == L"-y") {
            assumeYes = true;
        } else if (arg == L"--skip-proxy") {
            skipProxy = true;
        } else if (arg == L"--no-wait") {
            noWait = true;
        } else if (arg == L"--no-pause") {
            noPause = true;
        } else if (arg == L"--wait") {
            if (i + 1 >= argc) {
                std::wcout << L"--wait needs a number of seconds.\n";
                return 64;
            }
            wchar_t* end = nullptr;
            const long value = std::wcstol(argv[++i], &end, 10);
            if (!end || *end != L'\0' || value < 0 || value > 3600) {
                std::wcout << L"--wait expects an integer from 0 to 3600.\n";
                return 64;
            }
            waitSeconds = static_cast<int>(value);
        } else {
            std::wcout << L"Unknown option: " << arg << L"\nUse --help for usage.\n";
            return 64;
        }
    }
    if (noWait) waitSeconds = 0;
    if (selfTest) return commandSelfTest();
    if (argc == 1 && !noPause) noPause = false;
    // The real operations need elevated access to an already-elevated Skydive.
    if (!isElevated()) {
        if (status) {
            std::wcout << L"[info] --status without elevation may not be able to inspect the "
                          L"running Skydive process.\n";
            return commandStatus();
        }
        if (!relaunchElevated(argc, argv)) return 1;
        return 0;
    }
    if (status) return commandStatus();
    if (restore) return commandRestoreProxy(assumeYes);
    return commandFix(assumeYes, skipProxy, waitSeconds, argc == 1 && !noPause);
}
