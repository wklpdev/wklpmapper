#pragma once
#include "PhysicalMemory.h"
#include <cstdint>
#include <vector>

namespace PTWalk {

constexpr uint64_t PT_PRESENT       = 1ULL << 0;
constexpr uint64_t PT_LARGE_PAGE    = 1ULL << 7;
constexpr uint64_t PT_ADDR_MASK_4K  = 0x000FFFFFFFFFF000ULL;
constexpr uint64_t PT_ADDR_MASK_2M  = 0x000FFFFFFFE00000ULL;
constexpr uint64_t PT_ADDR_MASK_1G  = 0x000FFFFFC0000000ULL;

struct VirtualAddress {
    uint16_t pml4;
    uint16_t pdpt;
    uint16_t pd;
    uint16_t pt;
    uint16_t offset;

    static VirtualAddress FromVA(uint64_t va) {
        return {
            static_cast<uint16_t>((va >> 39) & 0x1FF),
            static_cast<uint16_t>((va >> 30) & 0x1FF),
            static_cast<uint16_t>((va >> 21) & 0x1FF),
            static_cast<uint16_t>((va >> 12) & 0x1FF),
            static_cast<uint16_t>(va & 0xFFF)
        };
    }
};

class PageTableWalker {
    PhysMem::PhysicalMemoryRW& m_phys;
    uint64_t m_cr3 = 0;

public:
    PageTableWalker(PhysMem::PhysicalMemoryRW& phys) : m_phys(phys) {}

    void SetCR3(uint64_t cr3) { m_cr3 = cr3 & PT_ADDR_MASK_4K; }
    uint64_t GetCR3() const { return m_cr3; }

    uint64_t TranslateVA(uint64_t va, bool* ok = nullptr) {
        if (!m_cr3) { if (ok) *ok = false; return 0; }
        auto idx = VirtualAddress::FromVA(va);
        bool readOk = false;

        uint64_t pml4e = m_phys.ReadPhys<uint64_t>(m_cr3 + idx.pml4 * 8, &readOk);
        if (!readOk) { if (ok) *ok = false; return 0; }
        if (!(pml4e & PT_PRESENT)) { if (ok) *ok = true; return 0; }  // not present is valid

        uint64_t pdpte = m_phys.ReadPhys<uint64_t>((pml4e & PT_ADDR_MASK_4K) + idx.pdpt * 8, &readOk);
        if (!readOk) { if (ok) *ok = false; return 0; }
        if (!(pdpte & PT_PRESENT)) { if (ok) *ok = true; return 0; }
        if (pdpte & PT_LARGE_PAGE) { if (ok) *ok = true; return (pdpte & PT_ADDR_MASK_1G) + (va & 0x3FFFFFFF); }

        uint64_t pde = m_phys.ReadPhys<uint64_t>((pdpte & PT_ADDR_MASK_4K) + idx.pd * 8, &readOk);
        if (!readOk) { if (ok) *ok = false; return 0; }
        if (!(pde & PT_PRESENT)) { if (ok) *ok = true; return 0; }
        if (pde & PT_LARGE_PAGE) { if (ok) *ok = true; return (pde & PT_ADDR_MASK_2M) + (va & 0x1FFFFF); }

        uint64_t pte = m_phys.ReadPhys<uint64_t>((pde & PT_ADDR_MASK_4K) + idx.pt * 8, &readOk);
        if (!readOk) { if (ok) *ok = false; return 0; }
        if (!(pte & PT_PRESENT)) { if (ok) *ok = true; return 0; }

        if (ok) *ok = true;
        return (pte & PT_ADDR_MASK_4K) + idx.offset;
    }

    bool ReadVirtual(uint64_t va, void* buffer, size_t size) {
        auto out = reinterpret_cast<uint8_t*>(buffer);
        size_t done = 0;
        while (done < size) {
            bool translateOk = false;
            uint64_t pa = TranslateVA(va + done, &translateOk);
            if (!translateOk || !pa) return false;
            size_t chunk = 0x1000 - ((va + done) & 0xFFF);
            if (chunk > size - done) chunk = size - done;
            if (!m_phys.ReadPhysical(pa, out + done, chunk))
                return false;
            done += chunk;
        }
        return true;
    }

    bool WriteVirtual(uint64_t va, const void* data, size_t size) {
        auto src = reinterpret_cast<const uint8_t*>(data);
        size_t done = 0;
        while (done < size) {
            bool translateOk = false;
            uint64_t pa = TranslateVA(va + done, &translateOk);
            if (!translateOk || !pa) return false;
            size_t chunk = 0x1000 - ((va + done) & 0xFFF);
            if (chunk > size - done) chunk = size - done;
            if (!m_phys.WritePhysical(pa, src + done, chunk))
                return false;
            done += chunk;
        }
        return true;
    }
};

using CrLogFn = void(*)(const wchar_t*);
static CrLogFn g_crLog = nullptr;

inline uint64_t FindSystemCR3(PhysMem::PhysicalMemoryRW& phys, uint64_t ntoskrnlVA = 0,
                               uint64_t maxScanPA = 0, bool safeOnly = false) {

    const auto& memRanges = phys.GetMemoryRanges();

    if (g_crLog) {
        wchar_t b[128];
        wsprintfW(b, L"[*] physical memory map: %u ranges", static_cast<uint32_t>(memRanges.size()));
        g_crLog(b);
        for (size_t i = 0; i < memRanges.size() && i < 16; i++) {
            wsprintfW(b, L"    range %u: 0x%I64X - 0x%I64X (%I64u MB)",
                static_cast<uint32_t>(i),
                memRanges[i].start,
                memRanges[i].start + memRanges[i].length,
                memRanges[i].length / (1024 * 1024));
            g_crLog(b);
        }
    }

    bool hasRanges = phys.HasMemoryRanges();

    // method 0: PROCESSOR_START_BLOCK low-memory scan (PCILeech algorithm)
    // the kernel loader places a PROCESSOR_START_BLOCK somewhere in the first 1MB
    // of physical memory. its position is randomized on recent Windows builds.
    // identification: JMP signature at +0x000, kernel VA (LmTarget) at +0x070,
    // system CR3 (DirectoryTableBase) at +0x0A0.
    // safe range: 0x1000-0xA0000 (first 640KB, before MmNonCached BSOD zone)
    if (g_crLog) g_crLog(L"[*] cr3 scan: PCILeech low-stub (0x1000-0x9F000, JMP sig)");

    for (uint64_t page = 0x1000; page < 0xA0000; page += 0x1000) {
        if (hasRanges && !phys.IsValidRAM(page, 0x1000)) continue;

        // check PROCESSOR_START_BLOCK JMP signature at +0x000
        // the first qword is a JMP REL32 instruction: E9 xx 06 01 00 00 00 00
        // mask: 0xffffffffffff00ff, displacement byte at +1 varies
        uint64_t jmpSig = phys.ReadPhys<uint64_t>(page);
        if ((jmpSig & 0xffffffffffff00ffULL) != 0x00000001000600E9ULL) continue;

        // validate LmTarget at +0x070 is a kernel VA
        uint64_t lmTarget = phys.ReadPhys<uint64_t>(page + 0x070);
        if ((lmTarget & 0xfffff80000000003ULL) != 0xfffff80000000000ULL) continue;

        // read CR3 at +0x0A0, must be page-aligned
        uint64_t cr3cand = phys.ReadPhys<uint64_t>(page + 0x0A0);
        if (cr3cand & 0xffffff0000000fffULL) continue;  // top 24 + bottom 12 bits must be 0
        if (!cr3cand) continue;

        if (g_crLog) {
            wchar_t b[200];
            wsprintfW(b, L"[+] PROCESSOR_START_BLOCK at PA 0x%I64X JMP=0x%I64X LmTarget=0x%I64X CR3=0x%I64X",
                page, jmpSig, lmTarget, cr3cand);
            g_crLog(b);
        }

        // safeOnly: structural match is enough
        if (safeOnly) {
            if (g_crLog) g_crLog(L"[+] cr3 accepted (safeOnly, JMP+LmTarget+CR3 validated)");
            return cr3cand;
        }

        // full validation: walk ntoskrnl VA through this CR3, check MZ
        if (ntoskrnlVA) {
            auto idx = VirtualAddress::FromVA(ntoskrnlVA);
            uint64_t pml4e = phys.ReadPhys<uint64_t>(cr3cand + idx.pml4 * 8);
            if (pml4e & PT_PRESENT) {
                uint64_t pdpte = phys.ReadPhys<uint64_t>((pml4e & PT_ADDR_MASK_4K) + idx.pdpt * 8);
                if (pdpte & PT_PRESENT) {
                    uint64_t physNt = 0;
                    if (pdpte & PT_LARGE_PAGE) {
                        physNt = (pdpte & PT_ADDR_MASK_1G) + (ntoskrnlVA & 0x3FFFFFFF);
                    } else {
                        uint64_t pde = phys.ReadPhys<uint64_t>((pdpte & PT_ADDR_MASK_4K) + idx.pd * 8);
                        if (pde & PT_PRESENT) {
                            if (pde & PT_LARGE_PAGE) {
                                physNt = (pde & PT_ADDR_MASK_2M) + (ntoskrnlVA & 0x1FFFFF);
                            } else {
                                uint64_t pte = phys.ReadPhys<uint64_t>((pde & PT_ADDR_MASK_4K) + idx.pt * 8);
                                if (pte & PT_PRESENT)
                                    physNt = (pte & PT_ADDR_MASK_4K) + (ntoskrnlVA & 0xFFF);
                            }
                        }
                    }
                    if (physNt) {
                        uint16_t magic = phys.ReadPhys<uint16_t>(physNt);
                        if (magic == 0x5A4D) {
                            if (g_crLog) g_crLog(L"[+] cr3 validated via ntoskrnl MZ");
                            return cr3cand;
                        }
                    }
                }
            }
            if (g_crLog) g_crLog(L"[!] MZ walk missed, stub CR3 invalid");
            continue;  // try next stub page; if none validate, fall through to method 1+
        }

        // no ntoskrnlVA to validate against
        return cr3cand;
    }

    if (g_crLog) g_crLog(L"[!] PROCESSOR_START_BLOCK not found in safe range 0x1000-0x9F000");

    // if we have no memory ranges, we cannot safely do a full scan
    // WinRing0 clones BSOD on any MmMapIoSpace to a non-RAM address
    if (!hasRanges) {
        if (g_crLog) g_crLog(L"[-] no physical memory map, aborting");
        return 0;
    }

    // method 1: scan for PML4 tables validated against known ntoskrnl VA
    // skipped in safeOnly mode
    if (ntoskrnlVA && !safeOnly) {
        if (g_crLog) {
            if (maxScanPA) {
                wchar_t b2[128];
                wsprintfW(b2, L"[*] cr3 scan: PML4 walk (capped at 0x%I64X)", maxScanPA);
                g_crLog(b2);
            } else {
                g_crLog(L"[*] cr3 scan: PML4 walk with ntoskrnl validation (RAM only)");
            }
        }
        auto idx = VirtualAddress::FromVA(ntoskrnlVA);
        uint32_t pagesScanned = 0;

        for (const auto& range : memRanges) {
            // skip ranges entirely above the cap
            if (maxScanPA && range.start >= maxScanPA) continue;

            uint64_t rangeEnd = range.start + range.length;
            if (maxScanPA && rangeEnd > maxScanPA) rangeEnd = maxScanPA;

            // page-align start up
            uint64_t pa = (range.start + 0xFFF) & ~0xFFFULL;
            if (pa == 0) pa = 0x1000;

            for (; pa < rangeEnd; pa += 0x1000) {
                pagesScanned++;
                uint64_t pml4e = phys.ReadPhys<uint64_t>(pa + idx.pml4 * 8);
                if (!(pml4e & PT_PRESENT)) continue;
                uint64_t pml4ePA = pml4e & PT_ADDR_MASK_4K;
                if (!pml4ePA || pml4ePA > 0x800000000ULL) continue;

                int kPresent = 0;
                for (int k = 256; k < 512 && kPresent < 3; k++) {
                    if (phys.ReadPhys<uint64_t>(pa + k * 8) & PT_PRESENT) kPresent++;
                }
                if (kPresent < 3) continue;

                uint64_t pdpte = phys.ReadPhys<uint64_t>(pml4ePA + idx.pdpt * 8);
                if (!(pdpte & PT_PRESENT)) continue;

                uint64_t physNt = 0;
                if (pdpte & PT_LARGE_PAGE) {
                    physNt = (pdpte & PT_ADDR_MASK_1G) + (ntoskrnlVA & 0x3FFFFFFF);
                } else {
                    uint64_t pdPA = pdpte & PT_ADDR_MASK_4K;
                    uint64_t pde = phys.ReadPhys<uint64_t>(pdPA + idx.pd * 8);
                    if (!(pde & PT_PRESENT)) continue;

                    if (pde & PT_LARGE_PAGE) {
                        physNt = (pde & PT_ADDR_MASK_2M) + (ntoskrnlVA & 0x1FFFFF);
                    } else {
                        uint64_t ptPA = pde & PT_ADDR_MASK_4K;
                        uint64_t pte = phys.ReadPhys<uint64_t>(ptPA + idx.pt * 8);
                        if (!(pte & PT_PRESENT)) continue;
                        physNt = (pte & PT_ADDR_MASK_4K) + (ntoskrnlVA & 0xFFF);
                    }
                }

                if (!physNt) continue;

                uint16_t magic = phys.ReadPhys<uint16_t>(physNt);
                if (magic == 0x5A4D) {
                    if (g_crLog) {
                        wchar_t b3[128];
                        wsprintfW(b3, L"[+] cr3=0x%I64X found after %u pages", pa, pagesScanned);
                        g_crLog(b3);
                    }
                    return pa;
                }
            }
        }
        if (g_crLog) {
            wchar_t b4[128];
            wsprintfW(b4, L"[!] PML4 walk done, %u pages scanned, no cr3", pagesScanned);
            g_crLog(b4);
        }
    }

    // method 2: self-referencing PML4 (works on older builds without KVAS)
    // skipped in safeOnly mode
    if (safeOnly) {
        if (g_crLog) g_crLog(L"[*] skipping PML4/self-ref (safeOnly), going to EPROCESS brute");
    } else {
    if (g_crLog) g_crLog(L"[*] cr3 scan: self-ref PML4 (RAM only)");
    for (const auto& range : memRanges) {
        if (maxScanPA && range.start >= maxScanPA) continue;
        uint64_t rangeEnd = range.start + range.length;
        if (maxScanPA && rangeEnd > maxScanPA) rangeEnd = maxScanPA;
        uint64_t pa = (range.start + 0xFFF) & ~0xFFFULL;
        if (pa == 0) pa = 0x1000;

        for (; pa < rangeEnd; pa += 0x1000) {
            uint64_t e256 = phys.ReadPhys<uint64_t>(pa + 256 * 8);
            if (!(e256 & PT_PRESENT)) continue;

            for (int i = 256; i < 512; i++) {
                uint64_t entry = phys.ReadPhys<uint64_t>(pa + i * 8);
                if (!(entry & PT_PRESENT)) continue;
                if ((entry & PT_ADDR_MASK_4K) != pa) continue;

                int present = 0;
                for (int k = 256; k < 512; k++) {
                    if (phys.ReadPhys<uint64_t>(pa + k * 8) & PT_PRESENT) present++;
                }
                if (present >= 4) return pa;
                break;
            }
        }
    }
    } // end if (!safeOnly) for methods 1+2

    // method 3: EPROCESS brute force
    // EPROCESS brute: reads fixed offsets within each page (no pointer following)
    // BUT MmNonCached still crashes on cached kernel pages above 0xA0000.
    // in safeOnly mode, only scan range 0 (0x1000-0xA0000) which is safe.
    // EPROCESS is almost never in the first 640K, so this is a last resort.
    if (safeOnly) {
        if (g_crLog) g_crLog(L"[*] EPROCESS brute skipped (safeOnly)");
    } else {
    if (g_crLog) g_crLog(L"[*] cr3 scan: EPROCESS brute (RAM only)");
    struct Layout { uint32_t nameOff; uint32_t pidOff; };
    constexpr Layout layouts[] = {
        { 0x5A8, 0x440 },  // 22H2, 11 21H2-23H2
        { 0x5A8, 0x448 },  // 11 24H2+
        { 0x5B0, 0x448 },  // 11 26100+
        { 0x550, 0x440 },  // insider / canary
        { 0x450, 0x2E8 },  // 1507-1607, 1903-1909
        { 0x458, 0x2E0 },  // 1703-1709
        { 0x450, 0x2E0 },  // 1803-1809
    };

    uint32_t eprocPages = 0;
    for (const auto& range : memRanges) {
        if (maxScanPA && range.start >= maxScanPA) continue;
        uint64_t rangeEnd = range.start + range.length;
        if (maxScanPA && rangeEnd > maxScanPA) rangeEnd = maxScanPA;
        uint64_t pa = (range.start + 0xFFF) & ~0xFFFULL;
        if (pa == 0) pa = 0x1000;

        if (g_crLog) {
            wchar_t rb[128];
            wsprintfW(rb, L"    EPROCESS scanning 0x%I64X - 0x%I64X", pa, rangeEnd);
            g_crLog(rb);
        }

        for (; pa < rangeEnd; pa += 0x1000) {
            eprocPages++;
            for (const auto& l : layouts) {
                if (pa + l.nameOff + 15 >= rangeEnd) continue;

                char name[16]{};
                if (!phys.ReadPhysical(pa + l.nameOff, name, 15)) continue;
                if (memcmp(name, "System", 7) != 0) continue;

                uint64_t pid = phys.ReadPhys<uint64_t>(pa + l.pidOff);
                if (pid != 4) continue;

                uint64_t dtb = phys.ReadPhys<uint64_t>(pa + 0x28);
                if ((dtb & 0xFFF) == 0 && dtb != 0 && dtb < 0x800000000ULL) {
                    if (g_crLog) {
                        wchar_t fb[128];
                        wsprintfW(fb, L"[+] EPROCESS at PA=0x%I64X, CR3=0x%I64X (%u pages)", pa, dtb, eprocPages);
                        g_crLog(fb);
                    }
                    return dtb;
                }
            }
        }
    }

    if (g_crLog) {
        wchar_t nb[128];
        wsprintfW(nb, L"[-] EPROCESS not found after %u pages", eprocPages);
        g_crLog(nb);
    }
    } // end if (!safeOnly) for EPROCESS brute
    return 0;
}

} // namespace PTWalk
