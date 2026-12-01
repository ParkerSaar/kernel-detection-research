# BYOVD Lifecycle Trace Surfaces

A comparative analysis of bring-your-own-vulnerable-driver (BYOVD) load /
exploit / unload cycles on Windows 11 (26100), focused on the forensic
traces each phase leaves and how a detection pipeline can key on the
residuals after a disciplined attacker has scrubbed the obvious entries.

**Scope boundary:** no novel vulnerabilities are disclosed. Every driver
referenced is from the public loldrivers.io catalogue, and every CVE
cited has been assigned and published. This document is a trace-surface
analysis, not an exploit writeup.

---

## 1. Why BYOVD trace surfaces matter

Any unsigned kernel code execution on a HVCI-off Windows box follows a
canonical shape:

1. Install a vulnerable but signed driver (service create + start, or
   direct-load via another primitive).
2. Call into the vulnerable driver's IOCTL surface to get a kernel
   primitive (arbitrary R/W, function call, buffer allocation).
3. Use that primitive to blit the attacker's payload into a kernel-
   accessible execution context.
4. Fire the payload (hijack a well-known entrypoint, call `IoCreate
   Driver`, etc.).
5. Clean up the vulnerable driver.

Steps 1, 2, and 5 each produce traces. Detection engineering keys on
residuals these leave even after a disciplined scrub. The "disciplined
attacker" assumption reflects the state of public manual-mapping
tooling in 2026 — kdmapper and its forks reliably scrub PiDDBCache,
MmUnloadedDrivers, WdFilter RuntimeDriversList, and the service key.

---

## 2. Reference BYOVDs

A representative set from loldrivers.io, chosen to span the common
primitive shapes:

| Driver | Primitive shape | Vendor | Blocklist (2026-11) | Notes |
|---|---|---|---|---|
| `iqvw64e.sys` | phys R/W + MmAllocateContiguousMemory wrapper | Intel | On blocklist | kdmapper default; highest AC fingerprint density |
| `RTCore64.sys` | phys R/W + MSR R/W | MSI (Afterburner) | On blocklist | High fingerprint density; widely catalogued |
| `gdrv.sys` | phys R/W | Gigabyte | On blocklist | Similar |
| `AsIO3.sys` | phys R/W | ASUS | Partial | Varies by version |
| `RtsUpx.sys` | phys R/W (CVE-2021-36925) + pool handling (CVE-2021-36924) | Realtek | Not on blocklist (as of 2026-10) | Lower fingerprint density; recently added to loldrivers.io |
| `WinRing0.sys` | MSR + I/O (not sufficient alone) | Various | On blocklist | Included for comparison; insufficient for manual-map on its own |

The RtsUpx line shows the tradeoff a disciplined attacker can exploit:
a less-catalogued driver with the same primitive shape as a well-known
alternative produces the same exploitation capability with a lower AC
fingerprint density.

---

## 3. Phase 1: install

### 3.1 Service-based install (`sc.exe create ... type=kernel && sc.exe start`)

**Traces left:**
- Service key: `HKLM\SYSTEM\CurrentControlSet\Services\<name>` — survives
  reboot unless explicitly deleted.
- `SYSTEM` event log Event ID 7045 (service installed) — persistent on
  disk, cloud-synced on some management agents.
- `SYSTEM` event log Event ID 7036 (service started/stopped).
- Amcache: driver binary hash + path lands in Amcache registry hive.
- ShimCache (AppCompatCache): driver's path + modification time.
- SRUDB.dat: the Windows System Resource Usage Database may log the
  kernel driver load.
- USN journal entry for the driver file.

**Scrub coverage (disciplined attacker):**
- Service key: deleted.
- Event log 7045/7036: not directly deletable from the attacker's own
  context; archived in the running `SYSTEM.evtx` which the running
  Event Log service holds. A scrubber either races the event log or
  works around it.
- Amcache: scrubbable if the attacker has hive-write access while the
  key is loaded.
- ShimCache: in-memory image is editable at kernel level before flush;
  on-disk serialization at shutdown may or may not include the entry
  depending on timing.
- SRUDB.dat: held by the Diagnostic Policy Service; scrubbable only on
  next boot before that service starts, which the attacker cannot
  guarantee.
- USN journal: scrubbable only if the volume is openable for raw write,
  which requires elevation beyond what's typical in the attacker's
  context.

**Residual signal for the defender:**
- Event log 7045 that was flushed to disk before the attacker's scrub
  (measured window: typically sub-second but non-zero on event batching
  intervals).
- Any cloud-synced ETW or event-log forwarding that already left the
  box.
- SRUDB.dat retention post-reboot (if the attacker didn't catch the
  boot-time flush).
- USN journal retention on volumes the attacker couldn't scrub.

### 3.2 Direct NtLoadDriver (bypasses service manager)

**Traces left:**
- No service key.
- Event log 7045 is NOT emitted (the service manager doesn't see it).
- Amcache: still populated via `MiLoadImage` → image notify
  routines.
- PiDDBCache / g_KernelHashBucketList: CI's own tracking still fires.
- WdFilter RuntimeDriversList: Defender's minifilter still sees the
  load.
- MmUnloadedDrivers (on unload).

**Scrub coverage:**
- PiDDBCache / g_KernelHashBucketList: well-documented scrub, requires
  resolved address + kernel R/W.
- WdFilter RuntimeDriversList: documented scrub, see section 3.4.
- Amcache: as above.

**Residual signal:**
- Same as 3.1 plus: a direct `NtLoadDriver` path skips service telemetry
  but doesn't skip CI telemetry. If PiDDBCache snapshot occurred before
  scrub, the entry survives.

---

## 4. Phase 2: exploit

Primitives map to IOCTL shapes. The trace surface varies:

### 4.1 Physical R/W primitives (iqvw64e, RTCore64, gdrv, AsIO3, RtsUpx)

**Trace surface during exploit:** generally zero. These drivers were
designed to expose physical memory access to diagnostic tooling; the
IOCTL path doesn't emit event-log entries or populate PiDDBCache beyond
the initial load. The attacker makes IOCTL calls that look identical
to legitimate diagnostic-tool traffic.

**Residual signal:** ETW events for `NtDeviceIoControlFile` are
emitted at ETW level for certain providers. Microsoft-Windows-Kernel-
Audit-API-Calls captures some of this. The signal is NtDeviceIoControl
targeting the BYOVD's device name with the IOCTL codes documented in
public exploit writeups.

### 4.2 Allocator-wrapper primitives (iqvw64e subop 0x26 only)

Subop 0x26 on iqvw64e wraps `MmAllocateContiguousMemory`. For the
attacker this is extremely valuable: it gives a POOL_HEADER-free kernel
buffer in one IOCTL call. For the defender it's a signal: a
`SystemBigPoolInformation` enumeration taken before scrub shows the
block (now absent on `MmAllocateContiguous*`-backed allocs — see
section 1 of the detection-surfaces paper).

Among the reference BYOVDs, only iqvw64e exposes this specific
primitive shape. Switching to any of the physical-R/W-only
alternatives forces the attacker to bootstrap allocation differently:
either call `MmAllocateContiguousMemory` themselves via a call
primitive (not every BYOVD has one), carve from an existing
contig block, or fall back to `ExAllocatePool` with the pool-tag
consequences.

### 4.3 Function-call primitives

A minority of BYOVDs (some newer loldrivers.io additions) expose a
"call arbitrary kernel function with chosen args" primitive. Trace
surface is low (one IOCTL call) but the capability is maximal.

---

## 5. Phase 3: payload installation and execution

The attacker takes MDL frames (`MmAllocatePagesForMdl` → `MmMapLocked
PagesSpecifyCache` → `MmProtectMdlSystemAddress`), blits bytes into
them, patches a well-known-to-be-called kernel export's prologue
(historically `NtAddAtom`) to redirect into a trigger stub that calls
`IoCreateDriver` with the attacker's entry point.

**Trace surface:**
- `IoCreateDriver` emits no event-log entry on its own but does create
  a `DRIVER_OBJECT` and attempts to add to `PsLoadedModuleList`.
- If the attacker's `DriverEntry` returns `STATUS_UNSUCCESSFUL`,
  Windows unregisters the driver object and does NOT keep an entry in
  the loaded-module list, but DOES add a `MmUnloadedDrivers` FIFO slot
  (see detection-surfaces §2.2).

**Scrub coverage:** FIFO slot scrubbed via kernel R/W (already have
it); DriverObject auto-cleaned by Windows; `PsLoadedModuleList`
never had the entry.

**Residual signal:**
- MmUnloadedDrivers pre-scrub snapshot.
- The `NtAddAtom` prologue was briefly patched during the trigger-stub
  install. If PatchGuard runs during the window (measurable: single-
  digit-millisecond to sub-second on heavily-loaded systems), it
  bugchecks the box — a visible signal in itself. A disciplined
  attacker restores the prologue BEFORE returning from the attacker's
  `DriverEntry`.

---

## 6. Phase 4: cleanup

### 6.1 BYOVD unload

`ControlService(SERVICE_CONTROL_STOP)` + `DeleteService` + delete
driver file + delete carrier files (if the attacker staged bytes from
an archive).

**Residual signal:**
- Pending-rename queue if the driver file is held open at delete time.
- USN journal entries for the deletes.
- Event log 7036 for the stop.

### 6.2 Attacker's own cleanup

Pool blocks the BYOVD allocated during exploitation (e.g., iqvw64e's
subop 0x26 allocations): the HV frees these via
`MmFreeContiguousMemory` from its own `DriverEntry` before any scanner
runs.

**Residual signal for the attacker's allocations:**
- The `MiContiguousVaList` entry is removed on free.
- No visible trace at the public-API level.

### 6.3 Loader-side scrubs

Documented loader-side scrubs that a disciplined attacker runs:

| Target | Purpose | Scrub cost |
|---|---|---|
| `PiDDBCache` | CI's driver-load cache | AVL walk, remove entry |
| `g_KernelHashBucketList` | CI hashbucket | Hash lookup, unlink |
| `MmUnloadedDrivers` | FIFO, 50 slots on 26100 | Zero slot + pool name buf |
| `WdFilter RuntimeDriversList` | Defender's own driver list | Walk list, overwrite name |
| Amcache (if accessible) | Usage-history cache | Registry hive edit |
| ShimCache | AppCompat cache | In-memory image edit |
| Service key | Install artefact | Registry delete |

Each scrub has a documented pre-scrub window measured in
milliseconds-to-seconds depending on EDR polling cadence. The window
IS the primary residual signal.

---

## 7. Detection summary

The question "did a BYOVD load on this box in the last 24 hours?" is
answerable with reasonable confidence IF:
- Event log 7045 / 7036 were captured by a forwarder before the
  attacker's scrub (sub-second window — often enough).
- Cloud-synced ETW captured `NtDeviceIoControlFile` to a device
  that doesn't exist in the current driver inventory.
- Amcache / ShimCache has a pending entry that wasn't scrubbed before
  the next boot.
- USN journal retention covers the install/delete cycle.

The question "is a stealth HV loaded RIGHT NOW on this box?" is
answerable by combining the BYOVD trace surface (which told us something
loaded) with the detection-surface residuals (which tell us something is
still here). Neither alone is sufficient; both together give a usable
signal.

---

## References

- loldrivers.io — Living Off The Land Drivers catalogue (every CVE and
  driver cited here is sourced from the catalogue).
- Microsoft Vulnerable Driver Blocklist (public revision history).
- Microsoft Defender WdFilter documentation (public portions).
- `nt!PiDDBCacheTable` and `nt!g_KernelHashBucketList` layouts:
  publicly documented in multiple reverse-engineering writeups.
- Alex Ionescu's `Windows Internals` chapters on Code Integrity and
  driver loading.
- MITRE ATT&CK T1068 (Exploitation for Privilege Escalation) + T1014
  (Rootkit) mapping.
