# wklpmapper

BYOVD kernel driver mapper. Maps unsigned drivers into kernel pool via HalDispatch hijack.

## Build

VS2022, x64 Release. PocDriver needs WDK (`PocDriver/build.bat`).

## Usage

```
wklpmapper.exe <driver.sys>
```

Needs admin. HVCI must be off.

## Notes

- CR3 discovery: PROCESSOR_START_BLOCK → PML4 brute → EPROCESS brute
- Execution: code cave in alternate module .text, HalDispatch+0x10 swap, NtSetIntervalProfile trigger
- Cleanup: PiDDB, HashBucketList, MmUnloadedDrivers, LDR entry, USN journal
- Fake PsLoadedModuleList entry for NMI stack walk evasion
- Pool tags mimic real system tags (FMfn, NtFs, MmSt etc)
- Build-dependent EPROCESS offsets — may need updating on new builds
