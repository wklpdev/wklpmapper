#pragma once
#include <cstdint>
#include <cstring>
#include <algorithm>
#include "PageTableWalker.h"
#include <functional>

namespace Trace {

using LogFn = std::function<void(const wchar_t*)>;
static LogFn g_log = [](const wchar_t*) {};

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

static uint64_t RipRelative(PTWalk::PageTableWalker& w, uint64_t lea, uint32_t instrLen = 7) {
    int32_t disp = 0;
    w.ReadVirtual(lea + 3, &disp, 4);
    return lea + instrLen + disp;
}

// PiDDBCacheTable: RTL_AVL_TABLE tracking every driver ever loaded via services
// anti-cheats enumerate this to find recently loaded (and unloaded) vulnerable drivers
static uint64_t FindPiDDBTable(PTWalk::PageTableWalker& w, uint64_t ntBase) {
    auto text = FindPESection(w, ntBase, ".text");
    if (!text.va) return 0;

    // lea rcx, [PiDDBCacheTable]; call ...; cmp eax, 0x408
    static const uint8_t s1[] = {
        0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00,
        0xE8, 0x00, 0x00, 0x00, 0x00,
        0x3D, 0x08, 0x04, 0x00, 0x00
    };
    uint64_t hit = ScanPattern(w, text.va, text.size, s1, "xxx????x????xxxxx", 17);
    if (hit) return RipRelative(w, hit);

    // lea rcx, [PiDDBCacheTable]; xor r14d, r14d
    static const uint8_t s2[] = {
        0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00,
        0x45, 0x33, 0xF6
    };
    hit = ScanPattern(w, text.va, text.size, s2, "xxx????xxx", 10);
    if (hit) return RipRelative(w, hit);

    // lea rcx, [PiDDBCacheTable]; call ...; mov ebx, eax
    static const uint8_t s3[] = {
        0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00,
        0xE8, 0x00, 0x00, 0x00, 0x00,
        0x8B, 0xD8
    };
    hit = ScanPattern(w, text.va, text.size, s3, "xxx????x????xx", 14);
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

    // BalancedRoot is a sentinel, real tree hangs off RightChild (+0x10)
    uint64_t rootNode = 0;
    w.ReadVirtual(table + 0x10, &rootNode, 8);
    if (!rootNode || rootNode < 0xFFFF000000000000ULL) {
        // try LeftChild as fallback
        w.ReadVirtual(table + 0x08, &rootNode, 8);
        if (!rootNode || rootNode < 0xFFFF000000000000ULL) {
            g_log(L"[!] PiDDB tree empty");
            return false;
        }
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

        // compare filename only (may be full path)
        const wchar_t* base = wcsrchr(entryName, L'\\');
        const wchar_t* cmp = base ? base + 1 : entryName;

        if (_wcsicmp(cmp, driverFile) == 0) {
            { wchar_t b[300]; wsprintfW(b, L"[+] PiDDB entry: 0x%I64X (%s)", node, entryName); g_log(b); }

            // unlink LIST_ENTRY
            uint64_t flink = 0, blink = 0;
            w.ReadVirtual(node + 0x20, &flink, 8);
            w.ReadVirtual(node + 0x28, &blink, 8);
            if (flink && blink && flink != node + 0x20) {
                w.WriteVirtual(flink + 8, &blink, 8);
                w.WriteVirtual(blink, &flink, 8);
            }

            // zero entry data so it can't be matched
            uint8_t zeros[0x28]{};
            w.WriteVirtual(node + 0x20, zeros, sizeof(zeros));

            g_log(L"[+] PiDDB entry cleaned");
            return true;
        }
    }

    g_log(L"[!] PiDDB entry not found");
    return false;
}

// KernelHashBucketList: another hash table of loaded drivers, checked by EAC/BE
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
                    // unlink
                    uint64_t flink = 0, blink = 0;
                    w.ReadVirtual(cur, &flink, 8);
                    w.ReadVirtual(cur + 8, &blink, 8);
                    if (flink && blink) {
                        w.WriteVirtual(flink + 8, &blink, 8);
                        w.WriteVirtual(blink, &flink, 8);
                    }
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

// wipe Windows event log for driver load (System log, Event ID 7045)
static void ClearDriverLoadEvents() {
    HANDLE hLog = OpenEventLogW(nullptr, L"System");
    if (!hLog) return;
    ClearEventLogW(hLog, nullptr);
    CloseEventLog(hLog);
}

static void CleanAll(PTWalk::PageTableWalker& w, uint64_t ntBase, const wchar_t* driverFile) {
    CleanPiDDB(w, ntBase, driverFile);
    CleanHashBucket(w, ntBase, driverFile);
    ClearDriverLoadEvents();
}

} // namespace Trace
