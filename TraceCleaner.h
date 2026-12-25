#pragma once
#include <cstdint>
#include <cstring>
#include <algorithm>
#include <windows.h>
#include <winioctl.h>
#include "PageTableWalker.h"
#include <functional>
#include <vector>

#ifndef USN_DELETE_FLAG_DELETE
#define USN_DELETE_FLAG_DELETE 1
#endif
#ifndef USN_DELETE_FLAG_NOTIFY
#define USN_DELETE_FLAG_NOTIFY 2
#endif

namespace Trace {

using LogFn = std::function<void(const wchar_t*)>;
static LogFn g_log = [](const wchar_t*) {};

// ============================================================================
//  utilities
// ============================================================================

struct SectionInfo { uint64_t va; uint32_t size; };

static SectionInfo FindPESection(PTWalk::PageTableWalker& w, uint64_t base, const char* name) {
    uint16_t magic = 0;
    w.ReadVirtual(base, &magic, 2);
    if (magic != 0x5A4D) return {};

    uint32_t peOff = 0;
    w.ReadVirtual(base + 0x3C, &peOff, 4);

    uint16_t numSec = 0, optSize = 0;
    w.ReadVirtual(base + peOff + 6, &numSec, 2);
    w.ReadVirtual(base + peOff + 20, &optSize, 2);

    uint64_t sec0 = base + peOff + 24 + optSize;
    size_t nameLen = strlen(name);

    for (int i = 0; i < numSec && i < 64; i++) {
        uint64_t s = sec0 + i * 40;
        char sn[8]{};
        w.ReadVirtual(s, sn, 8);
        if (memcmp(sn, name, nameLen) == 0) {
            uint32_t vsize = 0, rva = 0;
            w.ReadVirtual(s + 8, &vsize, 4);
            w.ReadVirtual(s + 12, &rva, 4);
            return { base + rva, vsize };
        }
    }
    return {};
}

static uint64_t ScanPattern(PTWalk::PageTableWalker& w, uint64_t start, uint32_t size,
                            const uint8_t* pat, const char* mask, size_t len) {
    constexpr uint32_t CHUNK = 0x1000;
    uint8_t buf[CHUNK];

    for (uint32_t off = 0; off + len <= size; off += CHUNK - (uint32_t)len) {
        uint32_t rd = (std::min)((uint32_t)CHUNK, size - off);
        if (!w.ReadVirtual(start + off, buf, rd)) continue;

        for (uint32_t j = 0; j + len <= rd; j++) {
            bool hit = true;
            for (size_t k = 0; k < len; k++) {
                if (mask[k] == 'x' && buf[j + k] != pat[k]) { hit = false; break; }
            }
            if (hit) return start + off + j;
        }
    }
    return 0;
}

// RIP-relative resolve — default: disp at offset 3, instruction length 7
static uint64_t RipRelative(PTWalk::PageTableWalker& w, uint64_t instr,
                            uint32_t dispOff = 3, uint32_t instrLen = 7) {
    int32_t disp = 0;
    w.ReadVirtual(instr + dispOff, &disp, 4);
    return instr + instrLen + disp;
}

// scan both .text and PAGE sections with a given pattern set
// returns first hit resolved through RipRelative
static uint64_t ScanSections(PTWalk::PageTableWalker& w, uint64_t ntBase,
                             const uint8_t* pat, const char* mask, size_t len,
                             uint32_t dispOff = 3, uint32_t instrLen = 7) {
    const char* sections[] = { "PAGE", ".text" };
    for (auto secName : sections) {
        auto sec = FindPESection(w, ntBase, secName);
        if (!sec.va) continue;
        uint64_t hit = ScanPattern(w, sec.va, sec.size, pat, mask, len);
        if (hit) return RipRelative(w, hit, dispOff, instrLen);
    }
    return 0;
}

// ============================================================================
//  PiDDB cleanup — improved: zeroes the actual name buffer before unlinking
// ============================================================================

static uint64_t FindPiDDBTable(PTWalk::PageTableWalker& w, uint64_t ntBase) {
    auto text = FindPESection(w, ntBase, ".text");
    if (!text.va) return 0;

    // pattern 1: lea rcx, [PiDDBCacheTable]; call ...; cmp eax, 0x408
    static const uint8_t s1[] = {
        0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00,
        0xE8, 0x00, 0x00, 0x00, 0x00,
        0x3D, 0x08, 0x04, 0x00, 0x00
    };
    uint64_t hit = ScanPattern(w, text.va, text.size, s1, "xxx????x????xxxxx", 17);
    if (hit) return RipRelative(w, hit);

    // pattern 2: lea rcx, [PiDDBCacheTable]; xor r14d, r14d
    static const uint8_t s2[] = {
        0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00,
        0x45, 0x33, 0xF6
    };
    hit = ScanPattern(w, text.va, text.size, s2, "xxx????xxx", 10);
    if (hit) return RipRelative(w, hit);

    // pattern 3: lea rcx, [PiDDBCacheTable]; call ...; mov ebx, eax
    static const uint8_t s3[] = {
        0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00,
        0xE8, 0x00, 0x00, 0x00, 0x00,
        0x8B, 0xD8
    };
    hit = ScanPattern(w, text.va, text.size, s3, "xxx????x????xx", 14);
    if (hit) return RipRelative(w, hit);

    // pattern 4 (24H2): lea rcx, [PiDDBCacheTable]; xor r15d, r15d
    static const uint8_t s4[] = {
        0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00,
        0x45, 0x33, 0xFF
    };
    hit = ScanPattern(w, text.va, text.size, s4, "xxx????xxx", 10);
    if (hit) return RipRelative(w, hit);

    return 0;
}

// AVL node layout:
// +0x00  RTL_BALANCED_LINKS (Parent, Left, Right, Balance) = 0x20 bytes
// +0x20  LIST_ENTRY  (Flink, Blink)
// +0x30  UNICODE_STRING DriverName (Length, MaxLen, pad, Buffer)
// +0x40  ULONG TimeDateStamp
// +0x44  NTSTATUS LoadStatus

static bool CleanPiDDB(PTWalk::PageTableWalker& w, uint64_t ntBase, const wchar_t* driverFile) {
    uint64_t table = FindPiDDBTable(w, ntBase);
    if (!table) {
        g_log(L"[!] PiDDBCacheTable not found");
        return false;
    }

    { wchar_t b[128]; wsprintfW(b, L"[+] PiDDBCacheTable: 0x%I64X", table); g_log(b); }

    // RTL_AVL_TABLE layout:
    // +0x00  RTL_BALANCED_LINKS BalancedRoot (Parent=+0x00, Left=+0x08, Right=+0x10)
    // +0x2C  NumberGenericTableElements
    uint32_t numElements = 0;
    w.ReadVirtual(table + 0x2C, &numElements, 4);
    { wchar_t b[128]; wsprintfW(b, L"[*] PiDDB elements: %u", numElements); g_log(b); }

    if (numElements == 0) {
        g_log(L"[!] PiDDB table genuinely empty (0 elements)");
        return false;
    }

    // try RightChild first (standard), then LeftChild, then Parent
    // Parent of the sentinel often points to the root node on some builds
    uint64_t rootNode = 0;
    const uint32_t offsets[] = { 0x10, 0x08, 0x00 };
    for (auto off : offsets) {
        uint64_t candidate = 0;
        w.ReadVirtual(table + off, &candidate, 8);
        if (candidate && candidate >= 0xFFFF000000000000ULL && candidate != table) {
            rootNode = candidate;
            { wchar_t b[128]; wsprintfW(b, L"[*] PiDDB root via +0x%X: 0x%I64X", off, rootNode); g_log(b); }
            break;
        }
    }

    if (!rootNode) {
        g_log(L"[!] PiDDB tree links all null despite non-zero element count");
        return false;
    }

    uint64_t stack[64];
    int sp = 0;
    stack[sp++] = rootNode;

    while (sp > 0) {
        uint64_t node = stack[--sp];
        if (!node || node < 0xFFFF000000000000ULL) continue;

        uint64_t left = 0, right = 0;
        w.ReadVirtual(node + 0x08, &left, 8);
        w.ReadVirtual(node + 0x10, &right, 8);
        if (left && sp < 62) stack[sp++] = left;
        if (right && sp < 62) stack[sp++] = right;

        uint16_t nameLen = 0;
        w.ReadVirtual(node + 0x30, &nameLen, 2);
        if (nameLen == 0 || nameLen > 512) continue;

        uint64_t nameBuf = 0;
        w.ReadVirtual(node + 0x38, &nameBuf, 8);
        if (!nameBuf) continue;

        wchar_t entryName[256]{};
        w.ReadVirtual(nameBuf, entryName, (std::min)(nameLen, (uint16_t)510));

        const wchar_t* base = wcsrchr(entryName, L'\\');
        const wchar_t* cmp = base ? base + 1 : entryName;

        if (_wcsicmp(cmp, driverFile) == 0) {
            { wchar_t b[300]; wsprintfW(b, L"[+] PiDDB entry: 0x%I64X (%s)", node, entryName); g_log(b); }

            // --- FIX: zero the actual name string in kernel memory ---
            // prevents recovery even if the node structure is scanned
            if (nameBuf && nameLen > 0) {
                std::vector<uint8_t> nameZeros(nameLen, 0);
                w.WriteVirtual(nameBuf, nameZeros.data(), nameLen);
            }

            // unlink LIST_ENTRY (secondary linked list through AVL nodes)
            uint64_t flink = 0, blink = 0;
            w.ReadVirtual(node + 0x20, &flink, 8);
            w.ReadVirtual(node + 0x28, &blink, 8);
            if (flink && blink && flink != node + 0x20) {
                w.WriteVirtual(flink + 8, &blink, 8);
                w.WriteVirtual(blink, &flink, 8);
            }

            // zero entry data (LIST_ENTRY + DriverName + TimeDateStamp + LoadStatus)
            // AVL links (Parent/Left/Right/Balance at +0x00) left intact to avoid tree corruption
            uint8_t zeros[0x28]{};
            w.WriteVirtual(node + 0x20, zeros, sizeof(zeros));

            g_log(L"[+] PiDDB entry cleaned");
            return true;
        }
    }

    g_log(L"[!] PiDDB entry not found");
    return false;
}

// ============================================================================
//  KernelHashBucketList cleanup — improved: zeroes name buffer before unlink
// ============================================================================

static uint64_t FindHashBucketList(PTWalk::PageTableWalker& w, uint64_t ntBase) {
    auto page = FindPESection(w, ntBase, "PAGE");
    if (!page.va) return 0;

    // lea rcx, [HashBucketList]; call ...; test al, al
    static const uint8_t s1[] = {
        0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00,
        0xE8, 0x00, 0x00, 0x00, 0x00,
        0x84, 0xC0
    };
    uint64_t hit = ScanPattern(w, page.va, page.size, s1, "xxx????x????xx", 14);
    if (hit) return RipRelative(w, hit);

    return 0;
}

// HashBucket entry layout:
// +0x00  LIST_ENTRY (Flink, Blink)
// +0x10  UNICODE_STRING DriverName
// +0x20  UNICODE_STRING CertName
static bool CleanHashBucket(PTWalk::PageTableWalker& w, uint64_t ntBase, const wchar_t* driverFile) {
    uint64_t listHead = FindHashBucketList(w, ntBase);
    if (!listHead) {
        g_log(L"[!] HashBucketList not found (non-fatal)");
        return false;
    }

    { wchar_t b[128]; wsprintfW(b, L"[+] HashBucketList: 0x%I64X", listHead); g_log(b); }

    uint64_t cur = 0;
    w.ReadVirtual(listHead, &cur, 8);

    for (int i = 0; i < 512 && cur && cur != listHead; i++) {
        uint16_t nameLen = 0;
        w.ReadVirtual(cur + 0x10, &nameLen, 2);

        if (nameLen > 0 && nameLen < 512) {
            uint64_t nameBuf = 0;
            w.ReadVirtual(cur + 0x18, &nameBuf, 8);

            if (nameBuf) {
                wchar_t name[256]{};
                w.ReadVirtual(nameBuf, name, (std::min)(nameLen, (uint16_t)510));

                const wchar_t* base = wcsrchr(name, L'\\');
                const wchar_t* cmp = base ? base + 1 : name;

                if (_wcsicmp(cmp, driverFile) == 0) {
                    // --- FIX: zero name buffer before unlinking ---
                    if (nameBuf && nameLen > 0) {
                        std::vector<uint8_t> nz(nameLen, 0);
                        w.WriteVirtual(nameBuf, nz.data(), nameLen);
                    }

                    // unlink
                    uint64_t flink = 0, blink = 0;
                    w.ReadVirtual(cur, &flink, 8);
                    w.ReadVirtual(cur + 8, &blink, 8);
                    if (flink && blink) {
                        w.WriteVirtual(flink + 8, &blink, 8);
                        w.WriteVirtual(blink, &flink, 8);
                    }

                    // zero node data to prevent partial recovery
                    uint8_t zeros[0x30]{};
                    w.WriteVirtual(cur, zeros, sizeof(zeros));

                    g_log(L"[+] HashBucket entry cleaned");
                    return true;
                }
            }
        }

        uint64_t next = 0;
        w.ReadVirtual(cur, &next, 8);
        cur = next;
    }

    g_log(L"[!] HashBucket entry not found (non-fatal)");
    return false;
}

// ============================================================================
//  MmUnloadedDrivers / MmLastUnloadedDriver — NEW
//  cleans the kernel ring buffer that tracks recently unloaded drivers
// ============================================================================

// MM_UNLOADED_DRIVER layout (x64):
// +0x00  UNICODE_STRING Name  (Length, MaxLen, pad, Buffer = 16 bytes)
// +0x10  PVOID ModuleStart
// +0x18  PVOID ModuleEnd
// +0x20  LARGE_INTEGER UnloadTime
// total: 0x28 per entry, 50 entries (MI_MAX_UNLOADED_DRIVERS)

static uint64_t FindMmUnloadedDrivers(PTWalk::PageTableWalker& w, uint64_t ntBase) {
    // MiRememberUnloadedDriver references MmUnloadedDrivers
    // pattern A: mov rax, [MmUnloadedDrivers]; test rax, rax
    //   48 8B 05 ?? ?? ?? ?? 48 85 C0
    static const uint8_t pA[] = {
        0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x85, 0xC0
    };
    uint64_t r = ScanSections(w, ntBase, pA, "xxx????xxx", 10);
    if (r) return r;

    // pattern B: mov r10, [MmUnloadedDrivers]; test r10, r10
    //   4C 8B 15 ?? ?? ?? ?? 4D 85 D2
    static const uint8_t pB[] = {
        0x4C, 0x8B, 0x15, 0x00, 0x00, 0x00, 0x00,
        0x4D, 0x85, 0xD2
    };
    r = ScanSections(w, ntBase, pB, "xxx????xxx", 10);
    if (r) return r;

    // pattern C (24H2): mov rax, [MmUnloadedDrivers]; xor ebx, ebx; test rax, rax
    //   48 8B 05 ?? ?? ?? ?? 33 DB 48 85 C0
    static const uint8_t pC[] = {
        0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00,
        0x33, 0xDB, 0x48, 0x85, 0xC0
    };
    r = ScanSections(w, ntBase, pC, "xxx????xxxxx", 12);
    if (r) return r;

    return 0;
}

static uint64_t FindMmLastUnloadedDriver(PTWalk::PageTableWalker& w, uint64_t ntBase) {
    // pattern A: mov eax, [MmLastUnloadedDriver]; cmp eax, 32h (50)
    //   8B 05 ?? ?? ?? ?? 83 F8 32
    static const uint8_t pA[] = {
        0x8B, 0x05, 0x00, 0x00, 0x00, 0x00,
        0x83, 0xF8, 0x32
    };
    uint64_t r = ScanSections(w, ntBase, pA, "xx????xxx", 9, 2, 6);
    if (r) return r;

    // pattern B: mov r8d, [MmLastUnloadedDriver]; cmp r8d, 32h
    //   44 8B 05 ?? ?? ?? ?? 41 83 F8 32
    static const uint8_t pB[] = {
        0x44, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00,
        0x41, 0x83, 0xF8, 0x32
    };
    r = ScanSections(w, ntBase, pB, "xxx????xxxx", 11);
    if (r) return r;

    // pattern C: cmp dword ptr [MmLastUnloadedDriver], 32h
    //   83 3D ?? ?? ?? ?? 32
    static const uint8_t pC[] = {
        0x83, 0x3D, 0x00, 0x00, 0x00, 0x00, 0x32
    };
    r = ScanSections(w, ntBase, pC, "xx????x", 7, 2, 7);
    if (r) return r;

    return 0;
}

static bool CleanMmUnloadedDrivers(PTWalk::PageTableWalker& w, uint64_t ntBase, const wchar_t* driverFile) {
    uint64_t pMmUnloaded = FindMmUnloadedDrivers(w, ntBase);
    if (!pMmUnloaded) {
        g_log(L"[!] MmUnloadedDrivers not found");
        return false;
    }

    // MmUnloadedDrivers is a POINTER to the array
    uint64_t arrayBase = 0;
    w.ReadVirtual(pMmUnloaded, &arrayBase, 8);
    if (!arrayBase || arrayBase < 0xFFFF000000000000ULL) {
        g_log(L"[!] MmUnloadedDrivers array null or uninitialized");
        return false;
    }

    { wchar_t b[128]; wsprintfW(b, L"[+] MmUnloadedDrivers: ptr=0x%I64X arr=0x%I64X", pMmUnloaded, arrayBase); g_log(b); }

    uint64_t pLastIdx = FindMmLastUnloadedDriver(w, ntBase);
    uint32_t lastIdx = 0;
    if (pLastIdx) {
        w.ReadVirtual(pLastIdx, &lastIdx, 4);
        { wchar_t b[128]; wsprintfW(b, L"[+] MmLastUnloadedDriver: idx=%u", lastIdx); g_log(b); }
    }

    // scan all 50 entries
    bool cleaned = false;
    for (uint32_t i = 0; i < 50; i++) {
        uint64_t entryVA = arrayBase + i * 0x28;

        uint16_t nameLen = 0;
        w.ReadVirtual(entryVA, &nameLen, 2);
        if (nameLen == 0 || nameLen > 512) continue;

        uint64_t nameBufPtr = 0;
        w.ReadVirtual(entryVA + 0x08, &nameBufPtr, 8);
        if (!nameBufPtr) continue;

        wchar_t name[256]{};
        w.ReadVirtual(nameBufPtr, name, (std::min)(nameLen, (uint16_t)510));

        const wchar_t* slash = wcsrchr(name, L'\\');
        const wchar_t* cmp = slash ? slash + 1 : name;

        if (_wcsicmp(cmp, driverFile) == 0) {
            // zero the name string buffer in kernel memory
            if (nameBufPtr && nameLen > 0) {
                std::vector<uint8_t> nameZeros(nameLen, 0);
                w.WriteVirtual(nameBufPtr, nameZeros.data(), nameLen);
            }

            // zero the entire MM_UNLOADED_DRIVER entry
            uint8_t zeros[0x28]{};
            w.WriteVirtual(entryVA, zeros, sizeof(zeros));

            { wchar_t b[300]; wsprintfW(b, L"[+] MmUnloadedDrivers[%u] cleaned (%s)", i, name); g_log(b); }
            cleaned = true;
        }
    }

    if (!cleaned) {
        g_log(L"[*] no matching MmUnloadedDrivers entry (expected on first run)");
    }

    return true;
}

// ============================================================================
//  ETW Threat Intelligence — disable/restore
//  patches EtwEventWrite to ret during sensitive operations
// ============================================================================

struct EtwState {
    uint64_t etwWriteVA = 0;
    uint8_t  origBytes[8]{};
    bool     patched = false;
};

static EtwState g_etwState;

// uses pre-parsed export table — the manual walk was doing thousands of
// individual ReadVirtual calls through the LRU cache and failing silently
static bool DisableEtwWrite(PTWalk::PageTableWalker& w, uint64_t ntBase,
                            const KMapper::ExportTable& ntExports) {
    g_etwState.patched = false;

    // try export names — covers most Windows builds
    static const char* names[] = {
        "EtwEventWrite",
        "EtwWrite",
        "EtwEventWriteFull",
        "EtwpEventWriteFull",
        "EtwEventWriteEx",
        nullptr
    };

    for (int n = 0; names[n]; n++) {
        g_etwState.etwWriteVA = KMapper::ResolveExportByName(ntExports, names[n]);
        if (g_etwState.etwWriteVA) {
            wchar_t b[128];
            wsprintfW(b, L"[+] ETW target: %S at 0x%I64X", names[n], g_etwState.etwWriteVA);
            g_log(b);
            break;
        }
    }

    // fallback: ParseExports skips forwarded exports, so do a raw walk
    // that also checks forwards and handles them
    if (!g_etwState.etwWriteVA) {
        uint32_t peOff = 0;
        w.ReadVirtual(ntBase + 0x3C, &peOff, 4);
        if (peOff) {
            uint8_t peHdr[0x120]{};
            if (w.ReadVirtual(ntBase + peOff, peHdr, sizeof(peHdr))) {
                uint32_t expRVA  = *reinterpret_cast<uint32_t*>(peHdr + 0x18 + 0x70);
                uint32_t expSize = *reinterpret_cast<uint32_t*>(peHdr + 0x18 + 0x74);
                if (expRVA && expSize) {
                    uint8_t expDir[0x28]{};
                    w.ReadVirtual(ntBase + expRVA, expDir, sizeof(expDir));

                    uint32_t nNames    = *reinterpret_cast<uint32_t*>(expDir + 0x18);
                    uint32_t namesTblR = *reinterpret_cast<uint32_t*>(expDir + 0x20);
                    uint32_t funcsTblR = *reinterpret_cast<uint32_t*>(expDir + 0x1C);
                    uint32_t ordsTblR  = *reinterpret_cast<uint32_t*>(expDir + 0x24);

                    if (nNames && nNames <= 0x10000) {
                        // bulk read all name RVAs + ordinals (fast, avoids per-entry reads)
                        std::vector<uint32_t> nameRVAs(nNames);
                        std::vector<uint16_t> ordinals(nNames);
                        w.ReadVirtual(ntBase + namesTblR, nameRVAs.data(), nNames * 4);
                        w.ReadVirtual(ntBase + ordsTblR, ordinals.data(), nNames * 2);

                        static const char* rawNames[] = { "EtwEventWrite", "EtwWrite", nullptr };
                        for (uint32_t i = 0; i < nNames && !g_etwState.etwWriteVA; i++) {
                            if (!nameRVAs[i]) continue;
                            char fname[32]{};
                            w.ReadVirtual(ntBase + nameRVAs[i], fname, 31);

                            for (int rn = 0; rawNames[rn]; rn++) {
                                if (strcmp(fname, rawNames[rn]) != 0) continue;

                                uint32_t funcRVA = 0;
                                w.ReadVirtual(ntBase + funcsTblR + ordinals[i] * 4, &funcRVA, 4);

                                if (funcRVA >= expRVA && funcRVA < expRVA + expSize) {
                                    char fwd[128]{};
                                    w.ReadVirtual(ntBase + funcRVA, fwd, 127);
                                    wchar_t b[256];
                                    wsprintfW(b, L"[*] %S is forwarded: %S", fname, fwd);
                                    g_log(b);
                                    continue; // can't resolve cross-module forwards here
                                }

                                g_etwState.etwWriteVA = ntBase + funcRVA;
                                wchar_t b[128];
                                wsprintfW(b, L"[+] ETW (raw walk): %S at 0x%I64X", fname, g_etwState.etwWriteVA);
                                g_log(b);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if (!g_etwState.etwWriteVA) {
        g_log(L"[!] ETW patch skipped — no EtwEventWrite in this ntoskrnl");
        g_log(L"    (mapping proceeds without ETW suppression)");
        return false;
    }

    // save original bytes
    if (!w.ReadVirtual(g_etwState.etwWriteVA, g_etwState.origBytes, sizeof(g_etwState.origBytes))) {
        g_log(L"[!] cant read EtwEventWrite prologue");
        return false;
    }

    // patch: xor eax, eax; ret  = STATUS_SUCCESS, 3 bytes
    uint8_t patch[] = { 0x33, 0xC0, 0xC3 };
    if (!w.WriteVirtual(g_etwState.etwWriteVA, patch, sizeof(patch))) {
        g_log(L"[!] cant patch EtwEventWrite");
        return false;
    }

    g_etwState.patched = true;
    { wchar_t b[128]; wsprintfW(b, L"[+] EtwEventWrite patched at 0x%I64X", g_etwState.etwWriteVA); g_log(b); }
    return true;
}

static bool RestoreEtwWrite(PTWalk::PageTableWalker& w) {
    if (!g_etwState.patched) return false;

    if (!w.WriteVirtual(g_etwState.etwWriteVA, g_etwState.origBytes, sizeof(g_etwState.origBytes))) {
        g_log(L"[!] CRITICAL: cant restore EtwEventWrite — system ETW is broken");
        return false;
    }

    g_etwState.patched = false;
    g_log(L"[+] EtwEventWrite restored");
    return true;
}

// ============================================================================
//  USN Journal cleanup — delete and recreate to remove driver file traces
// ============================================================================

static bool CleanUsnJournal(const wchar_t* volumePath) {
    HANDLE hVol = CreateFileW(volumePath,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, 0, nullptr);

    if (hVol == INVALID_HANDLE_VALUE) {
        g_log(L"[!] cant open volume for USN cleanup");
        return false;
    }

    // query current journal
    USN_JOURNAL_DATA journalData{};
    DWORD bytesReturned = 0;
    if (!DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL,
            nullptr, 0, &journalData, sizeof(journalData), &bytesReturned, nullptr)) {
        CloseHandle(hVol);
        g_log(L"[*] USN journal not present on volume");
        return true; // no journal = nothing to clean
    }

    // save params for recreation
    DWORDLONG savedMaxSize = journalData.MaximumSize;
    DWORDLONG savedAllocDelta = journalData.AllocationDelta;

    // delete the journal
    DELETE_USN_JOURNAL_DATA deleteData{};
    deleteData.UsnJournalID = journalData.UsnJournalID;
    deleteData.DeleteFlags = USN_DELETE_FLAG_DELETE | USN_DELETE_FLAG_NOTIFY;

    if (!DeviceIoControl(hVol, FSCTL_DELETE_USN_JOURNAL,
            &deleteData, sizeof(deleteData), nullptr, 0, &bytesReturned, nullptr)) {
        DWORD err = GetLastError();
        CloseHandle(hVol);
        { wchar_t b[128]; wsprintfW(b, L"[!] USN journal delete failed (0x%X)", err); g_log(b); }
        return false;
    }

    // recreate with same parameters
    CREATE_USN_JOURNAL_DATA createData{};
    createData.MaximumSize = savedMaxSize;
    createData.AllocationDelta = savedAllocDelta;

    DeviceIoControl(hVol, FSCTL_CREATE_USN_JOURNAL,
        &createData, sizeof(createData), nullptr, 0, &bytesReturned, nullptr);

    CloseHandle(hVol);
    g_log(L"[+] USN journal reset");
    return true;
}

// ============================================================================
//  main cleanup
// ============================================================================

// kernel-mode cleanup — call while phys R/W is active
static void CleanAll(PTWalk::PageTableWalker& w, uint64_t ntBase, const wchar_t* driverFile) {
    CleanPiDDB(w, ntBase, driverFile);
    CleanHashBucket(w, ntBase, driverFile);
    CleanMmUnloadedDrivers(w, ntBase, driverFile);
    // event log nuke removed — it was destructive and ineffective against ACs
}

// usermode cleanup — call after driver unload, no phys R/W needed
static void CleanAllUsermode(const wchar_t* driverPath) {
    if (!driverPath || !driverPath[0]) return;

    // determine volume from driver file path
    if (driverPath[1] == L':') {
        wchar_t vol[8];
        wsprintfW(vol, L"\\\\.\\%c:", driverPath[0]);
        CleanUsnJournal(vol);
    }
}

} // namespace Trace
