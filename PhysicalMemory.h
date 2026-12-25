#pragma once
#include <windows.h>
#include <cstdint>
#include <cstring>
#include <vector>
#include <algorithm>

namespace PhysMem {

// physical memory range from registry (Windows equivalent of e820)
struct PhysMemRange {
    uint64_t start;
    uint64_t length;
    uint64_t end() const {
        uint64_t e = start + length;
        return (e < start) ? ~0ULL : e;  // clamp on overflow
    }
};

// read the physical memory map from the registry
// parses HKLM\HARDWARE\RESOURCEMAP\System Resources\Physical Memory\.Translated
inline std::vector<PhysMemRange> GetPhysicalMemoryRanges() {
    std::vector<PhysMemRange> ranges;

    HKEY hKey = nullptr;
    LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"HARDWARE\\RESOURCEMAP\\System Resources\\Physical Memory",
        0, KEY_READ, &hKey);
    if (st != ERROR_SUCCESS) return ranges;

    DWORD dataSize = 0;
    DWORD type = 0;
    st = RegQueryValueExW(hKey, L".Translated", nullptr, &type, nullptr, &dataSize);
    if (st != ERROR_SUCCESS || type != REG_RESOURCE_LIST || dataSize < 24) {
        RegCloseKey(hKey);
        return ranges;
    }

    std::vector<uint8_t> data(dataSize);
    st = RegQueryValueExW(hKey, L".Translated", nullptr, nullptr, data.data(), &dataSize);
    RegCloseKey(hKey);
    if (st != ERROR_SUCCESS) return ranges;

    const uint8_t* p = data.data();
    if (dataSize < 4) return ranges;

    uint32_t listCount = *reinterpret_cast<const uint32_t*>(p);
    size_t off = 4;

    for (uint32_t li = 0; li < listCount && off + 16 < dataSize; li++) {
        off += 8;  // InterfaceType + BusNumber
        if (off + 8 > dataSize) break;

        uint32_t descCount = *reinterpret_cast<const uint32_t*>(p + off + 4);
        off += 8;  // Version(2) + Revision(2) + Count(4)

        for (uint32_t di = 0; di < descCount && off + 20 <= dataSize; di++) {
            uint8_t descType = p[off];
            uint16_t flags = *reinterpret_cast<const uint16_t*>(p + off + 2);
            uint64_t start = *reinterpret_cast<const uint64_t*>(p + off + 4);
            uint32_t rawLen = *reinterpret_cast<const uint32_t*>(p + off + 12);

            if (descType == 3) {  // CmResourceTypeMemory
                if (rawLen > 0)
                    ranges.push_back({ start, static_cast<uint64_t>(rawLen) });
            }
            else if (descType == 7) {  // CmResourceTypeMemoryLarge
                uint64_t actualLen = 0;
                if (flags & 0x0200)       // CM_RESOURCE_MEMORY_LARGE_40: len <<= 8
                    actualLen = static_cast<uint64_t>(rawLen) << 8;
                else if (flags & 0x0400)  // CM_RESOURCE_MEMORY_LARGE_48: len <<= 16
                    actualLen = static_cast<uint64_t>(rawLen) << 16;
                else if (flags & 0x0800)  // CM_RESOURCE_MEMORY_LARGE_64: len <<= 32
                    actualLen = static_cast<uint64_t>(rawLen) << 32;

                if (actualLen > 0)
                    ranges.push_back({ start, actualLen });
            }

            off += 20; // CM_PARTIAL_RESOURCE_DESCRIPTOR size on x64
        }
    }

    if (ranges.size() > 1) {
        std::sort(ranges.begin(), ranges.end(),
            [](const PhysMemRange& a, const PhysMemRange& b) { return a.start < b.start; });
        std::vector<PhysMemRange> merged;
        merged.push_back(ranges[0]);
        for (size_t i = 1; i < ranges.size(); i++) {
            auto& last = merged.back();
            if (ranges[i].start <= last.end()) {
                uint64_t newEnd = (ranges[i].end() > last.end()) ? ranges[i].end() : last.end();
                last.length = newEnd - last.start;
            } else {
                merged.push_back(ranges[i]);
            }
        }
        ranges = std::move(merged);
    }

    return ranges;
}

inline uint64_t GetPhysicalMemoryCap() {
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms) && ms.ullTotalPhys > 0) {
        return ms.ullTotalPhys + (4ULL << 30);
    }
    return 36ULL << 30;
}

// WNBIOS - ZwMapViewOfSection on \Device\PhysicalMemory
// IOCTLs: 0x80102040 (map), 0x80102044 (unmap)

constexpr DWORD IOCTL_WNBIOS_MAP   = 0x80102040;
constexpr DWORD IOCTL_WNBIOS_UNMAP = 0x80102044;

#pragma pack(push, 1)
struct WnbiosMapCmd {
    uint64_t size;              // 0x00: ViewSize
    uint64_t physical_address;  // 0x08: BusAddress
    uint64_t section_handle;    // 0x10
    uint64_t mapped_va;         // 0x18
    uint64_t section_object;    // 0x20
};
#pragma pack(pop)

using PhysLogFn = void(*)(const wchar_t*);

class PhysicalMemoryRW {
    HANDLE m_hDevice = INVALID_HANDLE_VALUE;
    std::vector<PhysMemRange> m_ramRanges;
    bool m_hasRanges = false;
    uint64_t m_physCap = 0;
    int m_rejectLog = 0;
    static constexpr int MAX_REJECT_LOG = 32;
    PhysLogFn m_log = nullptr;

    static constexpr uint64_t MAP_GRANULARITY = 0x200000; // 2MB
    static constexpr int CACHE_SLOTS = 4;

    struct CacheEntry {
        uint64_t pa   = ~0ULL;
        uint8_t* ptr  = nullptr;
        uint64_t size = 0;
        uint64_t sec  = 0;   // section handle
        uint64_t obj  = 0;   // section object
        uint32_t age  = 0;   // LRU counter
    };
    CacheEntry m_cache[CACHE_SLOTS];
    uint32_t   m_lruClock = 0;

public:
    PhysicalMemoryRW() = default;
private:
    PhysicalMemoryRW(const PhysicalMemoryRW&) = delete;
    PhysicalMemoryRW& operator=(const PhysicalMemoryRW&) = delete;

    void UnmapSlot(CacheEntry& e) {
        if (!e.ptr || m_hDevice == INVALID_HANDLE_VALUE) return;
        WnbiosMapCmd cmd{};
        cmd.section_handle = e.sec;
        cmd.mapped_va      = reinterpret_cast<uint64_t>(e.ptr);
        cmd.section_object = e.obj;
        DWORD ret = 0;
        DeviceIoControl(m_hDevice, IOCTL_WNBIOS_UNMAP,
            &cmd, sizeof(cmd), &cmd, sizeof(cmd), &ret, nullptr);
        e = CacheEntry{};
    }

    void FlushCache() {
        for (int i = 0; i < CACHE_SLOTS; i++)
            UnmapSlot(m_cache[i]);
    }

    uint8_t* MapPage(uint64_t pagePA) {
        // check all slots for a hit
        for (int i = 0; i < CACHE_SLOTS; i++) {
            auto& e = m_cache[i];
            if (e.ptr && pagePA >= e.pa && pagePA + 0x1000 <= e.pa + e.size) {
                e.age = ++m_lruClock;
                return e.ptr + static_cast<size_t>(pagePA - e.pa);
            }
        }

        // miss, find a free slot or evict LRU
        int victim = 0;
        uint32_t oldest = ~0u;
        for (int i = 0; i < CACHE_SLOTS; i++) {
            if (!m_cache[i].ptr) { victim = i; break; }
            if (m_cache[i].age < oldest) { oldest = m_cache[i].age; victim = i; }
        }
        UnmapSlot(m_cache[victim]);

        // 2MB-aligned mapping
        uint64_t mapBase = pagePA & ~(MAP_GRANULARITY - 1);
        uint64_t mapSize = MAP_GRANULARITY;

        if (m_physCap > 0 && mapBase + mapSize > m_physCap) {
            mapSize = (m_physCap > mapBase) ? ((m_physCap - mapBase) & ~0xFFFULL) : 0x1000;
        }
        if (mapSize < 0x1000) mapSize = 0x1000;

        WnbiosMapCmd cmd{};
        cmd.physical_address = mapBase;
        cmd.size             = mapSize;

        DWORD ret = 0;
        BOOL ok = DeviceIoControl(m_hDevice, IOCTL_WNBIOS_MAP,
            &cmd, sizeof(cmd), &cmd, sizeof(cmd), &ret, nullptr);

        if (!ok || !cmd.mapped_va) {
            // 2MB fail, try single page
            mapBase = pagePA;
            mapSize = 0x1000;
            cmd = WnbiosMapCmd{};
            cmd.physical_address = mapBase;
            cmd.size             = mapSize;
            ok = DeviceIoControl(m_hDevice, IOCTL_WNBIOS_MAP,
                &cmd, sizeof(cmd), &cmd, sizeof(cmd), &ret, nullptr);
            if (!ok || !cmd.mapped_va) return nullptr;
        }

        auto& slot    = m_cache[victim];
        slot.pa       = mapBase;
        slot.ptr      = reinterpret_cast<uint8_t*>(cmd.mapped_va);
        slot.size     = mapSize;
        slot.sec      = cmd.section_handle;
        slot.obj      = cmd.section_object;
        slot.age      = ++m_lruClock;
        return slot.ptr + static_cast<size_t>(pagePA - slot.pa);
    }

public:
    void SetLog(PhysLogFn fn) { m_log = fn; }

    bool Open() {
        m_hDevice = CreateFileW(
            L"\\\\.\\WNBIOS",
            GENERIC_READ | GENERIC_WRITE,
            0, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr
        );
        if (m_hDevice == INVALID_HANDLE_VALUE) return false;

        m_physCap = GetPhysicalMemoryCap();

        m_ramRanges = GetPhysicalMemoryRanges();
        m_hasRanges = !m_ramRanges.empty();

        if (m_log) {
            wchar_t b[256];
            MEMORYSTATUSEX ms{};
            ms.dwLength = sizeof(ms);
            GlobalMemoryStatusEx(&ms);
            wsprintfW(b, L"[phys] WNBIOS ZwMapViewOfSection mode");
            m_log(b);
            wsprintfW(b, L"[phys] installed RAM: %I64u MB, cap: 0x%I64X",
                ms.ullTotalPhys / (1024 * 1024), m_physCap);
            m_log(b);

            if (!m_hasRanges) {
                m_log(L"[phys] WARNING: registry RAM map empty, blacklist+cap fallback");
            } else {
                wsprintfW(b, L"[phys] registry RAM map: %u ranges",
                    static_cast<uint32_t>(m_ramRanges.size()));
                m_log(b);
                for (size_t i = 0; i < m_ramRanges.size() && i < 24; i++) {
                    wsprintfW(b, L"  [%u] 0x%I64X - 0x%I64X (%I64u MB)",
                        static_cast<uint32_t>(i),
                        m_ramRanges[i].start, m_ramRanges[i].end(),
                        m_ramRanges[i].length / (1024 * 1024));
                    m_log(b);
                }
            }
        }

        if (!ProbeIOCTL()) {
            if (m_log) m_log(L"[-] IOCTL probe FAILED, struct mismatch or driver rejected map");
            Close();
            return false;
        }
        if (m_log) m_log(L"[+] IOCTL probe OK");

        return true;
    }

private:
    bool ProbeIOCTL() {
        constexpr uint64_t PROBE_PA   = 0x1000;  // IVT area, always valid RAM
        constexpr uint64_t PROBE_SIZE = 0x1000;   // one page

        WnbiosMapCmd mapCmd{};
        mapCmd.physical_address = PROBE_PA;
        mapCmd.size             = PROBE_SIZE;

        DWORD ret = 0;
        if (!DeviceIoControl(m_hDevice, IOCTL_WNBIOS_MAP,
                &mapCmd, sizeof(mapCmd), &mapCmd, sizeof(mapCmd), &ret, nullptr)) {
            if (m_log) {
                wchar_t b[128];
                wsprintfW(b, L"[probe] MAP IOCTL failed, GetLastError=%u", GetLastError());
                m_log(b);
            }
            return false;
        }

        // validate output fields
        uint8_t* va = reinterpret_cast<uint8_t*>(mapCmd.mapped_va);
        if (!va) {
            if (m_log) m_log(L"[probe] MAP returned null VA");
            return false;
        }
        // mapped_va must be usermode (< 0x7FFFFFFFFFFF on x64)
        if (mapCmd.mapped_va > 0x7FFFFFFFFFFFULL) {
            if (m_log) m_log(L"[probe] MAP returned kernel VA, struct mismatch");
            return false;
        }
        // section_handle must be non-zero
        if (!mapCmd.section_handle) {
            if (m_log) m_log(L"[probe] MAP returned zero section_handle, struct mismatch");
            return false;
        }

        uint8_t probe_byte = 0;
        __try {
            probe_byte = va[0];
            (void)probe_byte;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            if (m_log) m_log(L"[probe] AV reading mapped VA, struct mismatch");
            // try unmap anyway
            WnbiosMapCmd unmapCmd{};
            unmapCmd.section_handle = mapCmd.section_handle;
            unmapCmd.mapped_va      = mapCmd.mapped_va;
            unmapCmd.section_object = mapCmd.section_object;
            DeviceIoControl(m_hDevice, IOCTL_WNBIOS_UNMAP,
                &unmapCmd, sizeof(unmapCmd), &unmapCmd, sizeof(unmapCmd), &ret, nullptr);
            return false;
        }

        WnbiosMapCmd unmapCmd{};
        unmapCmd.section_handle = mapCmd.section_handle;
        unmapCmd.mapped_va      = mapCmd.mapped_va;
        unmapCmd.section_object = mapCmd.section_object;

        if (!DeviceIoControl(m_hDevice, IOCTL_WNBIOS_UNMAP,
                &unmapCmd, sizeof(unmapCmd), &unmapCmd, sizeof(unmapCmd), &ret, nullptr)) {
            if (m_log) {
                wchar_t b[128];
                wsprintfW(b, L"[probe] UNMAP IOCTL failed, GetLastError=%u", GetLastError());
                m_log(b);
            }
            return false;
        }

        return true;
    }

public:
    void Close() {
        FlushCache();
        if (m_hDevice != INVALID_HANDLE_VALUE) {
            CloseHandle(m_hDevice);
            m_hDevice = INVALID_HANDLE_VALUE;
        }
    }

    ~PhysicalMemoryRW() { Close(); }

    bool IsValidRAM(uint64_t pa, size_t size) const {
        uint64_t end = pa + size;
        if (end < pa) return false;  // overflow

        // layer 1: hard blacklist
        if (pa < 0x1000) return false;
        if (end > 0xA0000 && pa < 0x100000) return false;
        if (end > 0xC0000000ULL && pa < 0x100000000ULL) return false;

        // layer 2: upper bound
        if (pa >= m_physCap || end > m_physCap) return false;

        // layer 3: registry whitelist
        if (m_hasRanges) {
            for (const auto& r : m_ramRanges) {
                if (pa >= r.start && end <= r.end())
                    return true;
            }
            return false;
        }

        return true;
    }

    const std::vector<PhysMemRange>& GetMemoryRanges() const { return m_ramRanges; }
    bool HasMemoryRanges() const { return m_hasRanges; }
    uint64_t GetPhysCap() const { return m_physCap; }

    bool ReadPhysical(uint64_t physAddr, void* buffer, size_t size) {
        if (m_hDevice == INVALID_HANDLE_VALUE || !buffer || !size) return false;
        if (!IsValidRAM(physAddr, size)) {
            if (m_log && m_rejectLog < MAX_REJECT_LOG) {
                wchar_t b[128];
                wsprintfW(b, L"[phys] BLOCKED read: PA=0x%I64X size=0x%X", physAddr, static_cast<uint32_t>(size));
                m_log(b);
                m_rejectLog++;
                if (m_rejectLog == MAX_REJECT_LOG) m_log(L"[phys] (further rejections silenced)");
            }
            memset(buffer, 0, size);
            return false;
        }

        auto out = reinterpret_cast<uint8_t*>(buffer);
        size_t done = 0;

        while (done < size) {
            uint64_t curPA = physAddr + done;
            uint64_t pagePA = curPA & ~0xFFFULL;
            uint32_t pageOff = static_cast<uint32_t>(curPA & 0xFFF);
            size_t chunk = 0x1000 - pageOff;
            if (chunk > size - done) chunk = size - done;

            uint8_t* mapped = MapPage(pagePA);
            if (!mapped) {
                memset(out + done, 0, size - done);
                return false;
            }

            memcpy(out + done, mapped + pageOff, chunk);
            done += chunk;
        }

        return true;
    }

    bool WritePhysical(uint64_t physAddr, const void* data, size_t size) {
        if (m_hDevice == INVALID_HANDLE_VALUE || !data || !size) return false;
        if (!IsValidRAM(physAddr, size)) {
            if (m_log && m_rejectLog < MAX_REJECT_LOG) {
                wchar_t b[128];
                wsprintfW(b, L"[phys] BLOCKED write: PA=0x%I64X size=0x%X", physAddr, static_cast<uint32_t>(size));
                m_log(b);
                m_rejectLog++;
                if (m_rejectLog == MAX_REJECT_LOG) m_log(L"[phys] (further rejections silenced)");
            }
            return false;
        }

        auto src = reinterpret_cast<const uint8_t*>(data);
        size_t done = 0;

        while (done < size) {
            uint64_t curPA = physAddr + done;
            uint64_t pagePA = curPA & ~0xFFFULL;
            uint32_t pageOff = static_cast<uint32_t>(curPA & 0xFFF);
            size_t chunk = 0x1000 - pageOff;
            if (chunk > size - done) chunk = size - done;

            uint8_t* mapped = MapPage(pagePA);
            if (!mapped) return false;

            memcpy(mapped + pageOff, src + done, chunk);
            done += chunk;
        }

        return true;
    }

    template<typename T>
    T ReadPhys(uint64_t physAddr, bool* ok = nullptr) {
        T val{};
        bool result = ReadPhysical(physAddr, &val, sizeof(T));
        if (ok) *ok = result;
        return val;
    }

    template<typename T>
    bool WritePhys(uint64_t physAddr, const T& val) {
        return WritePhysical(physAddr, &val, sizeof(T));
    }

    bool IsOpen() const { return m_hDevice != INVALID_HANDLE_VALUE; }
    HANDLE GetHandle() const { return m_hDevice; }
};

} // namespace PhysMem
