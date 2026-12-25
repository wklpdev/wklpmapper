#pragma once
#include <windows.h>
#include <psapi.h>
#include <cstdint>
#include <cstring>
#include <memory>
#include <functional>
#include "PhysicalMemory.h"

#pragma comment(lib, "psapi.lib")

namespace DrvPatch {

using LogFn = std::function<void(const wchar_t*)>;
static LogFn g_log = [](const wchar_t*) {};
void SetLog(LogFn fn) { g_log = fn; }

static uintptr_t GetKernelModuleBase(const wchar_t* driverPath) {
    const wchar_t* fn = wcsrchr(driverPath, L'\\');
    fn = fn ? fn + 1 : driverPath;

    {
        wchar_t buf[300];
        wsprintfW(buf, L"[patch] searching for module: %s", fn);
        g_log(buf);
    }

    LPVOID drivers[2048];
    DWORD needed = 0;
    if (!EnumDeviceDrivers(drivers, sizeof(drivers), &needed)) {
        g_log(L"[patch] EnumDeviceDrivers failed");
        return 0;
    }

    DWORD count = needed / sizeof(LPVOID);
    {
        wchar_t buf[128];
        wsprintfW(buf, L"[patch] %lu drivers loaded", count);
        g_log(buf);
    }

    for (DWORD i = 0; i < count; i++) {
        wchar_t name[MAX_PATH]{};
        if (GetDeviceDriverBaseNameW(drivers[i], name, MAX_PATH)) {
            if (_wcsicmp(name, fn) == 0) {
                wchar_t buf[128];
                wsprintfW(buf, L"[patch] found: %s at 0x%I64X", name, (uint64_t)(uintptr_t)drivers[i]);
                g_log(buf);
                return (uintptr_t)drivers[i];
            }
        }
    }

    // not found
    g_log(L"[patch] module not found, last 10 loaded drivers:");
    for (DWORD i = (count > 10 ? count - 10 : 0); i < count; i++) {
        wchar_t name[MAX_PATH]{};
        if (GetDeviceDriverBaseNameW(drivers[i], name, MAX_PATH)) {
            wchar_t buf[300];
            wsprintfW(buf, L"[patch]   [%lu] %s @ 0x%I64X", i, name, (uint64_t)(uintptr_t)drivers[i]);
            g_log(buf);
        }
    }
    return 0;
}

static uint64_t VirtToPhys(PhysMem::PhysicalMemoryRW& pm, uint64_t cr3, uint64_t va) {
    uint64_t pml4i = (va >> 39) & 0x1FF;
    uint64_t pdpti = (va >> 30) & 0x1FF;
    uint64_t pdi   = (va >> 21) & 0x1FF;
    uint64_t pti   = (va >> 12) & 0x1FF;
    uint64_t e;

    if (!pm.ReadPhysical(cr3 + pml4i * 8, &e, 8) || !(e & 1)) return 0;

    uint64_t pdpt = e & 0x000FFFFFFFFFF000ULL;
    if (!pm.ReadPhysical(pdpt + pdpti * 8, &e, 8) || !(e & 1)) return 0;
    if (e & 0x80) return (e & 0xFFFFC0000000ULL) | (va & 0x3FFFFFFF);

    uint64_t pd = e & 0x000FFFFFFFFFF000ULL;
    if (!pm.ReadPhysical(pd + pdi * 8, &e, 8) || !(e & 1)) return 0;
    if (e & 0x80) return (e & 0xFFFFFFFE00000ULL) | (va & 0x1FFFFF);

    uint64_t pt = e & 0x000FFFFFFFFFF000ULL;
    if (!pm.ReadPhysical(pt + pti * 8, &e, 8) || !(e & 1)) return 0;
    return (e & 0x000FFFFFFFFFF000ULL) | (va & 0xFFF);
}

// iSharePp.sys MmMapIoSpace null-check patch
// read handler at 0x80A3, write handler at 0x8255, cave at 0x18786

static const uint8_t kExpectedAtPatchSite[] = { 0x4C, 0x8B, 0xC0, 0x83, 0xE9, 0x01 };
static const uint8_t kExpectedRepMovsb[]    = { 0xF3, 0xA4 };

struct PatchEntry {
    uint32_t rva;
    const uint8_t* bytes;
    uint32_t len;
    const char* tag;
};

static const uint8_t kReadJmp[] = { 0xE9, 0xDE, 0x06, 0x01, 0x00, 0x90 };

static const uint8_t kReadCave[] = {
    0x4C, 0x8B, 0xC0,                          // mov r8, rax
    0x48, 0x85, 0xC0,                          // test rax, rax
    0x74, 0x08,                                // jz .null (+8 -> offset 16)
    0x83, 0xE9, 0x01,                          // sub ecx, 1
    0xE9, 0x13, 0xF9, 0xFE, 0xFF,             // jmp 0x80A9
    0xB3, 0x01,                                // mov bl, 1
    0xE9, 0x4E, 0xF9, 0xFE, 0xFF              // jmp 0x80EB
};

static const uint8_t kWriteJmp[] = { 0xE9, 0x43, 0x05, 0x01, 0x00, 0x90 };

static const uint8_t kWriteCave[] = {
    0x4C, 0x8B, 0xC0,                          // mov r8, rax
    0x48, 0x85, 0xC0,                          // test rax, rax
    0x74, 0x08,                                // jz .null (+8 -> offset 16)
    0x83, 0xE9, 0x01,                          // sub ecx, 1
    0xE9, 0xAE, 0xFA, 0xFE, 0xFF,             // jmp 0x825B
    0x40, 0xB5, 0x01,                          // mov bpl, 1
    0xE9, 0xF1, 0xFA, 0xFE, 0xFF              // jmp 0x82A6
};

static const PatchEntry kPatches[] = {
    { 0x80A3,  kReadJmp,   sizeof(kReadJmp),   "read-jmp"   },
    { 0x18786, kReadCave,  sizeof(kReadCave),  "read-cave"  },
    { 0x8255,  kWriteJmp,  sizeof(kWriteJmp),  "write-jmp"  },
    { 0x1879D, kWriteCave, sizeof(kWriteCave), "write-cave" },
};

static bool ReadKernelBytes(PhysMem::PhysicalMemoryRW& pm, uint64_t cr3,
                            uint64_t va, void* buf, size_t len) {
    uint8_t* dst = static_cast<uint8_t*>(buf);
    size_t done = 0;
    while (done < len) {
        uint64_t pa = VirtToPhys(pm, cr3, va + done);
        if (!pa) return false;
        // read up to page boundary
        size_t pageRem = 0x1000 - ((va + done) & 0xFFF);
        size_t chunk = (len - done < pageRem) ? len - done : pageRem;
        if (!pm.ReadPhysical(pa, dst + done, chunk)) return false;
        done += chunk;
    }
    return true;
}

bool PatchDriver(PhysMem::PhysicalMemoryRW& pm, const wchar_t* driverPath, uint64_t cr3) {
    uint32_t test = 0;
    if (!pm.ReadPhysical(0x1000, &test, 4)) {
        g_log(L"[-] phys read failed on safe address");
        return false;
    }

    uintptr_t drvBase = GetKernelModuleBase(driverPath);
    if (!drvBase) {
        g_log(L"[-] driver module not found in kernel");
        return false;
    }
    {
        wchar_t buf[128];
        wsprintfW(buf, L"[patch] driver base: 0x%I64X", (uint64_t)drvBase);
        g_log(buf);
    }

    {
        wchar_t buf[128];
        wsprintfW(buf, L"[patch] using CR3: 0x%I64X", cr3);
        g_log(buf);
    }

    struct Verify {
        uint32_t rva;
        const uint8_t* expected;
        uint32_t len;
        const char* name;
    };

    Verify checks[] = {
        { 0x80A3, kExpectedAtPatchSite, sizeof(kExpectedAtPatchSite), "read-site"  },
        { 0x8255, kExpectedAtPatchSite, sizeof(kExpectedAtPatchSite), "write-site" },
        { 0x80DD, kExpectedRepMovsb,    sizeof(kExpectedRepMovsb),    "read-crash" },
        { 0x8293, kExpectedRepMovsb,    sizeof(kExpectedRepMovsb),    "write-crash"},
    };

    for (auto& v : checks) {
        uint8_t actual[8]{};
        uint64_t va = (uint64_t)drvBase + v.rva;
        if (!ReadKernelBytes(pm, cr3, va, actual, v.len)) {
            wchar_t buf[128];
            wsprintfW(buf, L"[-] verify read failed: %hs at RVA 0x%X", v.name, v.rva);
            g_log(buf);
            return false;
        }
        if (memcmp(actual, v.expected, v.len) != 0) {
            wchar_t buf[256];
            wsprintfW(buf, L"[-] binary mismatch at %hs (RVA 0x%X): got %02X%02X%02X%02X%02X%02X",
                v.name, v.rva, actual[0], actual[1], actual[2], actual[3], actual[4], actual[5]);
            g_log(buf);
            g_log(L"[-] driver binary differs from expected, aborting patch");
            return false;
        }
    }
    g_log(L"[patch] binary verification passed");

    {
        uint8_t cave[58]{};
        if (!ReadKernelBytes(pm, cr3, (uint64_t)drvBase + 0x18786, cave, sizeof(cave))) {
            g_log(L"[-] cant read code cave");
            return false;
        }
        bool clean = true;
        for (int i = 0; i < 47; i++) { // only need 47 of the 58 bytes
            if (cave[i] != 0xCC) { clean = false; break; }
        }
        if (!clean) {
            g_log(L"[-] code cave not clean, already patched?");
            return false;
        }
    }

    // cave first, then JMPs
    PatchEntry ordered[] = {
        { 0x18786, kReadCave,  sizeof(kReadCave),  "read-cave"  },
        { 0x1879D, kWriteCave, sizeof(kWriteCave), "write-cave" },
        { 0x80A3,  kReadJmp,   sizeof(kReadJmp),   "read-jmp"   },
        { 0x8255,  kWriteJmp,  sizeof(kWriteJmp),  "write-jmp"  },
    };

    for (auto& p : ordered) {
        uint64_t va = (uint64_t)drvBase + p.rva;
        // may span a page boundary, write per-page
        size_t done = 0;
        while (done < p.len) {
            uint64_t curVA = va + done;
            uint64_t pa = VirtToPhys(pm, cr3, curVA);
            if (!pa) {
                wchar_t buf[128];
                wsprintfW(buf, L"[-] virt2phys failed: %hs at RVA 0x%X+%u", p.tag, p.rva, (uint32_t)done);
                g_log(buf);
                return false;
            }
            size_t pageRem = 0x1000 - (curVA & 0xFFF);
            size_t chunk = (p.len - done < pageRem) ? p.len - done : pageRem;
            if (!pm.WritePhysical(pa, p.bytes + done, chunk)) {
                wchar_t buf[128];
                wsprintfW(buf, L"[-] phys write failed: %hs at PA 0x%I64X", p.tag, pa);
                g_log(buf);
                return false;
            }
            done += chunk;
        }
    }

    for (auto& p : ordered) {
        uint8_t readback[32]{};
        uint64_t va = (uint64_t)drvBase + p.rva;
        if (!ReadKernelBytes(pm, cr3, va, readback, p.len)) {
            wchar_t buf[128];
            wsprintfW(buf, L"[!] readback failed: %hs", p.tag);
            g_log(buf);
            // non-fatal, write likely succeeded
        } else if (memcmp(readback, p.bytes, p.len) != 0) {
            wchar_t buf[128];
            wsprintfW(buf, L"[-] readback mismatch: %hs, patch may not have taken", p.tag);
            g_log(buf);
            return false;
        }
    }

    g_log(L"[+] MmMapIoSpace null-checks patched");
    return true;
}

} // namespace DrvPatch
