#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <cstdio>
#include <string>
#include <vector>
#include <atomic>
#include <ctime>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ntdll.lib")

#include "Protections.h"
#include "ByovdMapper.h"

static std::atomic<bool> g_busy{false};
static HANDLE g_logHandle = INVALID_HANDLE_VALUE;

// WriteFile direct, no CRT buffer
static void LogRaw(const char* s, int len) {
    if (g_logHandle != INVALID_HANDLE_VALUE && len > 0) {
        DWORD w = 0;
        if (!WriteFile(g_logHandle, s, static_cast<DWORD>(len), &w, nullptr) || w != static_cast<DWORD>(len)) {
            // write failed
            return;
        }
        FlushFileBuffers(g_logHandle);
    }
}

void LogInit() {
    // build log path next to the exe, not in CWD
    wchar_t exePath[MAX_PATH]{};
    DWORD exeLen = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (exeLen == 0 || exeLen >= MAX_PATH) {
        // fall back to CWD
        wcscpy_s(exePath, L"wklpmapper.log");
    } else {
        wchar_t* lastSlash = wcsrchr(exePath, L'\\');
        if (lastSlash) wcscpy_s(lastSlash + 1, MAX_PATH - (lastSlash - exePath + 1), L"wklpmapper.log");
        else wcscpy_s(exePath, L"wklpmapper.log");
    }

    g_logHandle = CreateFileW(exePath,
        FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
        OPEN_ALWAYS, FILE_FLAG_WRITE_THROUGH, nullptr);
    if (g_logHandle != INVALID_HANDLE_VALUE) {
        time_t t = time(nullptr);
        tm lt{}; localtime_s(&lt, &t);
        char ts[128];
        int n = sprintf_s(ts, "\r\n========== %04d-%02d-%02d %02d:%02d:%02d ==========\r\n",
            lt.tm_year+1900, lt.tm_mon+1, lt.tm_mday, lt.tm_hour, lt.tm_min, lt.tm_sec);
        LogRaw(ts, n);
    }
}

static void WriteLogFile(const wchar_t* msg) {
    if (g_logHandle != INVALID_HANDLE_VALUE) {
        char buf[1024];
        int len = WideCharToMultiByte(CP_UTF8, 0, msg, -1, buf + 20, sizeof(buf) - 24, nullptr, nullptr);
        if (len > 0) {
            DWORD tick = GetTickCount();
            int prefix = sprintf_s(buf, 20, "[%lu] ", tick);
            memmove(buf + prefix, buf + 20, len);
            int total = prefix + len - 1;
            buf[total] = '\r'; buf[total+1] = '\n';
            LogRaw(buf, total + 2);
        }
    }
}

// console + file
void Log(const wchar_t* msg) {
    wprintf(L"%s\n", msg);
    WriteLogFile(msg);
}

// file only — sub-module verbose output
void LogFile(const wchar_t* msg) {
    WriteLogFile(msg);
}

LONG WINAPI CrashHandler(EXCEPTION_POINTERS* ep) {
    wprintf(L"[-] crash at 0x%p code 0x%08X\n",
            ep->ExceptionRecord->ExceptionAddress,
            ep->ExceptionRecord->ExceptionCode);
    Byovd::CrashCleanup();
    return EXCEPTION_CONTINUE_SEARCH;
}

int wmain(int argc, wchar_t* argv[]) {
    SetUnhandledExceptionFilter(CrashHandler);
    LogInit();
    Prot::SetLog(Log);
    Byovd::SetLog(Log);
    Byovd::SetLogFile(LogFile);

    wprintf(L"\n  wklpmapper v1.1\n\n");

    if (!Prot::IsAdmin()) {
        wprintf(L"[-] need admin\n");
        return 1;
    }
    wprintf(L"[+] admin ok\n");

    auto s = Prot::Check();
    wprintf(L"[%c] hvci %s\n", s.hvci ? '-' : '+', s.hvci ? L"on" : L"off");
    wprintf(L"[%c] blocklist %s\n", s.blocklist ? '-' : '+', s.blocklist ? L"on" : L"off");

    if (s.hvci) {
        wprintf(L"\n[!] hvci on, phys writes blocked\n");
        wprintf(L"    bcdedit /set hypervisorenforcedcodeintegrity off\n");
        return 1;
    }

    if (argc < 2) {
        wprintf(L"\nusage: wklpmapper.exe <driver.sys>\n");
        return 1;
    }

    std::wstring path = argv[1];
    auto dot = path.find_last_of(L".");
    if (dot == std::wstring::npos || _wcsicmp(path.substr(dot).c_str(), L".sys") != 0) {
        wprintf(L"[-] not .sys\n");
        return 1;
    }

    std::wstring name = path;
    auto sl = name.find_last_of(L"\\");
    if (sl != std::wstring::npos) name = name.substr(sl + 1);

    wprintf(L"\n[*] %s\n", name.c_str());

    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                             nullptr, OPEN_EXISTING, 0, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        wprintf(L"[-] cant open file\n");
        return 1;
    }

    DWORD sz = GetFileSize(hf, nullptr);
    if (sz < 0x100 || sz > 8 * 1024 * 1024) {
        wprintf(L"[-] bad size\n");
        CloseHandle(hf);
        return 1;
    }

    std::vector<uint8_t> pe(sz);
    DWORD rd = 0;
    ReadFile(hf, pe.data(), sz, &rd, nullptr);
    CloseHandle(hf);

    if (rd != sz) {
        wprintf(L"[-] read incomplete\n");
        return 1;
    }

    if (sz < sizeof(IMAGE_DOS_HEADER)) {
        wprintf(L"[-] too small\n");
        return 1;
    }

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(pe.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        wprintf(L"[-] not PE\n");
        return 1;
    }

    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > sz) {
        wprintf(L"[-] corrupt header\n");
        return 1;
    }

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(pe.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        wprintf(L"[-] not x64 driver\n");
        return 1;
    }

    wprintf(L"[+] %lu bytes, %d sections, ep 0x%X\n",
            sz, nt->FileHeader.NumberOfSections,
            nt->OptionalHeader.AddressOfEntryPoint);
    wprintf(L"\n");

    bool ok = Byovd::Mapper::MapDriver(pe.data(), pe.size());
    wprintf(L"\n");

    if (ok) {
        Sleep(500);
        HANDLE hCheck = OpenEventW(SYNCHRONIZE, FALSE, L"Global\\wklpPocAlive");
        if (hCheck) {
            CloseHandle(hCheck);
            wprintf(L"[+] %s mapped + driver alive (event found)\n", name.c_str());
        } else {
            wprintf(L"[~] %s mapped but event not found\n", name.c_str());
        }
    } else {
        wprintf(L"[-] map failed\n");
        return 1;
    }

    if (g_logHandle != INVALID_HANDLE_VALUE) {
        char end[64];
        int n = sprintf_s(end, "[%lu] === done ===\r\n", GetTickCount());
        LogRaw(end, n);
        CloseHandle(g_logHandle);
    }
    return 0;
}
