# wklpmapper

Usermode kernel driver mapper using BYOVD physical memory R/W. Maps unsigned drivers into kernel pool via `HalDispatchTable` hijack and `NtQueryIntervalProfile` trigger, with full trace cleanup.

## How it works

```
BYOVD load ─► phys R/W ─► CR3 discovery ─► ntoskrnl export resolve
    │                                              │
    ▼                                              ▼
pool alloc via code cave stub ◄── HalDispatchTable+8 swap
    │                                              │
    ▼                                              ▼
PE map (relocs + imports + cookie) ─► DriverEntry call
    │
    ▼
header wipe + trace clean (PiDDB / HashBucket / event log)
```

## Features

- **BYOVD physical memory** — signed driver (WNBIOS/WinRing0 family) exposes `ZwMapViewOfSection` on `\Device\PhysicalMemory` via IOCTLs
- **CR3 discovery** — three-method cascade: PROCESSOR_START_BLOCK scan (PCILeech algo), PML4 brute with MZ validation, EPROCESS brute (multi-build offset table)
- **Kernel execution** — code cave shellcode in ntoskrnl `.text` padding, triggered through `HalDispatchTable+8` → `NtQueryIntervalProfile`
- **Full PE mapping** — section copy, base relocations, recursive import resolution across kernel modules, security cookie fixup, fake `DRIVER_OBJECT` allocation
- **Trace cleanup** — PiDDB cache AVL unlink, KernelHashBucketList unlink, `BaseDllName.Length` zeroing in LDR entry, System event log clear
- **Anti-forensics** — random service name, random temp path, driver file overwritten with random bytes before deletion

## Requirements

- Windows 10/11 x64
- Administrator privileges
- **HVCI must be disabled** — the mapper writes executable shellcode into ntoskrnl code caves, which HVCI blocks via EPT enforcement
- Vulnerable driver blocklist should be disabled (or the embedded driver must not be on it)

## Usage

```
wklpmapper.exe <driver.sys>
```

The mapper will:
1. Check for admin, HVCI status, and blocklist
2. Drop and load the signed vulnerable driver as a kernel service
3. Obtain physical memory R/W through the driver's IOCTLs
4. Find the system CR3 (DirectoryTableBase)
5. Resolve ntoskrnl exports by walking the PE in physical memory
6. Allocate kernel pool via `ExAllocatePoolWithTag` (code cave + HalDispatch trigger)
7. Map the target driver: headers, sections, relocations, imports
8. Call `DriverEntry` via the same HalDispatch trigger mechanism
9. Wipe PE headers, discard INIT/.rsrc sections
10. Clean PiDDB, HashBucket, LDR entry, event log
11. Unload and delete the vulnerable driver

On success, the mapper verifies the driver is alive by checking for the `Global\wklpPocAlive` event (created by the included PocDriver).

## Limitations

- **No HVCI bypass** — exits if HVCI is enabled. Code cave execution requires writable+executable kernel pages, which the hypervisor denies.
- **No KPP/PatchGuard evasion** — `HalDispatchTable` modifications are transient (write → trigger → restore), but aggressive PG timers on recent builds may still catch it mid-swap.
- **Build-dependent offsets** — CR3 EPROCESS brute uses hardcoded offset tables. New Windows builds may require updates.
- **BYOVD blocklist** — Microsoft's vulnerable driver blocklist is updated regularly. The embedded driver may be blocked on systems with current definitions.

## Build

Visual Studio 2022, x64 Release. Solution file: `wklpmapper.sln`.

The PocDriver requires WDK to build separately (`PocDriver/build.bat`).

## Project structure

```
main.cpp              entry point, CLI, logging
ByovdMapper.h         orchestrator — load BYOVD, map driver, clean traces
KernelMapper.h        PE mapper — alloc, relocs, imports, entry call
PageTableWalker.h     CR3 discovery + virtual memory R/W via page table walk  
PhysicalMemory.h      physical memory R/W through WNBIOS IOCTLs
ServiceLoader.h       driver service create/start/stop/delete
TraceCleaner.h        PiDDB, HashBucket, event log cleanup
DriverPatcher.h       optional MmMapIoSpace null-check patcher for iSharePp.sys
Protections.h         HVCI, Defender, blocklist detection and disable helpers
VulnDriverBytes.h     embedded signed driver binary
PocDriver/            minimal kernel driver that creates a named event (proof of life)
```

## Disclaimer

Research tool. The embedded vulnerable driver is a signed, publicly known binary. All techniques demonstrated are documented in public security research.
