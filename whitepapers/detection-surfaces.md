# Detection Surfaces of Manual-Mapped Unsigned Kernel Code on Windows 11

A measurement-driven catalogue of signals a defender can key on when a stealth-
oriented unsigned hypervisor is present on a Windows 11 system (tested against
26100). Each entry is derived from live measurement against a reference
implementation using the `hv_probe` harness.

**Status**: draft, measurement-backed for 26100. Earlier builds (19041+)
cross-referenced from prior art, not independently measured here.

**Threat model**: a defender assumes the attacker has achieved kernel code
execution via a BYOVD manual-map and has had an opportunity to scrub the
load-time forensic tables. The attacker's code is executing from kernel
MDL-mapped frames that are not backed by any image on disk and not registered
in any loaded-module list. This catalogue documents the signals that
*remain* after the attacker has done the obvious scrubbing.

---

## 1. Pool allocator surface

### 1.1 `SystemBigPoolInformation` — zero signal after pool-to-contig migration

**What historical implementations left:** one or more entries under a BYOVD-
derived pool tag, visible to any ring-3 caller of
`NtQuerySystemInformation(SystemBigPoolInformation)`. Prior-art stealth HVs
left at least the per-CPU VpData block, the NPT roots, the module snapshot,
and the redirect plan as pool entries.

**What a well-engineered implementation can eliminate entirely:** by
migrating every persistent allocation into a single `MmAllocateContiguous
NodeMemory`-backed heap, the attacker eliminates all `POOL_HEADER`-bearing
kernel allocations after bringup. The single `MmAllocateContiguousMemory`
call that reserves the heap does not place a `POOL_HEADER` and does not
appear in `SystemBigPoolInformation`. This pattern has been observed in
public manual-mapping literature and is reproducible against standard
kernel documentation.

**Residual signal for the defender:**
- `MmAllocateContiguousMemory` blocks are tracked by nt's own contig
  allocator bookkeeping (`MiContiguousVaList` or equivalent on this build).
  No public API exposes this list, but a kernel-mode EDR with enough
  authorization can enumerate it. Entries with no corresponding loaded-
  module ownership are candidates.
- A single multi-MiB contig allocation is detectable at the PFN-DB level:
  it is a run of allocated non-pool PFNs with uniform ownership. Even
  without a public API, this has a shape — a "contiguous RW region of
  size N, owner null, not in the loaded-module list, not in the pool
  list." The exact size varies by implementation; on a public-reference
  manual-mapped stealth HV the budget is dominated by per-CPU VP data,
  NPT trees, and the module snapshot, with the total typically falling
  between a few MiB and a few tens of MiB depending on CPU count and
  how aggressively the implementation shares state across CPUs.

**Defender cost:** requires a kernel-mode enumerator (usermode walks cannot
see `MiContiguousVaList`). Once built, the enumeration is O(N) over
contig allocations, which is small in absolute terms on a typical box.

**Attacker cost to hide:** significant. The attacker can't easily avoid
making ONE large contig allocation at bringup. The only ways to reduce
the signal: shrink the heap to track measured peak usage (every MiB above
the live peak is dead-slack that only increases the PFN-DB signature), or
split the heap into multiple smaller contig blocks at the cost of
complexity in the bump allocator and extra `MmAllocateContiguousMemory`
calls (each itself a signal). The trade-off is analyzed in Section 6.

### 1.2 `ExAllocatePool` + any variant — zero after pool-to-contig migration

Same migration eliminates the per-call entries. The residual signal is
whatever the single-contig-block signal in 1.1 captures.

### 1.3 Non-paged pool tag coverage

If the attacker uses any `ExAllocatePool2(POOL_FLAG_NON_PAGED, size, tag)`
call during bringup OR runtime, the tag surfaces in `SystemBigPool
Information` (allocations ≥ page size) or in the per-tag `NtQuerySystem
Information(SystemPoolTagInformation)` table. A tag the attacker chose to
mimic a legitimate vendor is a nonzero but low-signal match against the
vendor's actual allocations elsewhere on the box.

**Measurement note:** on a reference 26100 build with no stealth HV loaded,
the baseline tag count is [TBD — fill from hv_probe baseline]. Any new
tag appearing in a measurement run after HV load is a direct signal.

---

## 2. Loaded-module surface

### 2.1 `PsLoadedModuleList` (nt!PsLoadedModuleList)

**What historical implementations left:** one entry per manually-mapped
driver, visible to `NtQuerySystemInformation(SystemModuleInformation)`.
Scrub is well-documented: remove the `LDR_DATA_TABLE_ENTRY` + the
`KLDR_DATA_TABLE_ENTRY` + any hashbucket / PiDDB entries.

**What a well-engineered implementation can eliminate:** a manual-mapped
driver that returns `STATUS_UNSUCCESSFUL` from `DriverEntry` is
automatically unregistered by Windows. The `DRIVER_OBJECT` is cleaned up,
the entry in `PsLoadedModuleList` is never added (or is added and then
removed as part of the failed-load path). The attacker still has their
code executing in the MDL frames, but has no presence in any loaded-
module enumeration.

**Residual signal:** none in the module list itself. The attacker is
genuinely not in it. Detection must move to other surfaces.

### 2.2 `MmUnloadedDrivers` FIFO

**What historical implementations leave:** on a failed `IoCreateDriver`
(or a successful load followed by unload), the driver's name string
lands in the 50-slot `MmUnloadedDrivers` FIFO. The entry contains the
driver name wchar buffer and timestamp.

**Attacker's scrub:** zero the slot header + the pool-allocated name
string via a kernel-mode physical-memory primitive. Requires knowing the
address of `nt!MmUnloadedDrivers` on the running build — resolved at
bringup via PDB / symbol lookup / signature scan.

**Residual signal after scrub:**
- Timing: there's a window between the `IoCreateDriver` call and the
  attacker's scrub during which an EDR driver can snapshot the FIFO.
  Measured window on a reference box is [TBD ms from hv_probe timing
  measurements].
- Partial scrubs: an implementation that scrubs the slot header but not
  the pool string, or vice versa, leaves a half-zeroed entry that is
  itself the signal.
- The slot's `CurrentTime` field being zeroed while the surrounding
  slots have valid times is a signal.

**Defender cost:** low. A periodic snapshot of the FIFO (e.g., every
500 ms from a signed EDR driver) catches the pre-scrub window.

### 2.3 `PiDDBCache` / `g_KernelHashBucketList` (CI)

[TBD — fill from measurement. These are the Code Integrity tables that
log every driver load for signing verification. A manual-mapped driver
that bypasses `IoLoadDriver` doesn't land here organically but the BYOVD
used for the manual-map DOES. Scrub removes the BYOVD's entries.]

### 2.4 WdFilter RuntimeDriversList (Defender)

[TBD — fill from measurement. Defender's minifilter maintains its own
runtime driver list. Scrub removes the BYOVD's entry. Residual signal:
timing window + any Defender telemetry that already streamed to the
cloud.]

---

## 3. Memory-view surface

### 3.1 RWX / RX pages not backed by a loaded image

**What historical implementations left:** the attacker's code in MDL
frames at some KVA with `PAGE_EXECUTE_READ` or worse. Enumerating
executable kernel pages and cross-referencing against the loaded-module
list surfaces anything in RWX / RX kernel memory with no owning image.

**What a well-engineered implementation can eliminate:**
- Guest-PT NX flip: the attacker's executable pages are flipped to R+NX
  in the **guest** page table while retaining X in a **host-private
  page-table chain** used only when VMEXITs run. Scanner walking guest
  CR3 sees R+NX on every exec section.
- NPT ghost-mapping: at the NPT (hardware second-level) level, the
  attacker's physical frames are redirected via tree-1 (guest-visible)
  to a decoy frame from a legitimate boot driver. Scanner reading the
  attacker's bytes gets a legitimate driver's `.text` instead.

**Residual signal for the defender:**
- **Page present-but-zero / present-but-decoy consistency.** A real
  driver's pages typically carry its OWN bytes (not another driver's).
  If an EDR with physmap access samples byte X from PA Y via the NPT T1
  view and compares to the same byte via a direct MSR-backed read of
  the raw physical memory, the two values differ for ghost-mapped
  pages.
- **PTE flag combination.** Guest PT entries that are R+NX with a
  present bit but whose content doesn't match what the owning module's
  PE says that page should contain. Requires walking the owning module,
  which the ghost-map hides — but a cross-check against loaded-module
  memory vs. on-disk module memory (both of which the attacker couldn't
  have hidden) reveals a discrepancy.
- **Cross-CR3 read deltas.** A page read via the kernel's own CR3 vs.
  via the host private CR3 would differ. Defender doesn't have the
  attacker's host CR3, but if there's a measurable timing difference
  for reads through NPT T1 vs. T2, that's a signal — [TBD measure
  with hv_probe].

### 3.2 Non-image RWX / RX kernel pages — direct enumeration

A kernel-mode EDR can enumerate PTEs in the kernel half with the exec
bit set and cross-reference against `PsLoadedModuleList`. Pages that
aren't within any module's extent are the signal. After the
guest-PT NX flip above, the attacker's pages are no longer executable
in the guest view, so this enumeration finds nothing for the attacker
specifically — but the detector finds a cleaner kernel overall, which
is itself a signal: fewer unaccounted executable pages than expected.

---

## 4. Instruction-level surface (SVM intercepts)

### 4.1 Timing deltas on rare instructions

When a hypervisor intercepts a rare instruction (CPUID, RDMSR,
VMMCALL), the RDTSC delta across the instruction grows by the exit cost
(measured on reference box: [TBD] cycles for a minimum-work VMMCALL
exit, [TBD] cycles for the CPUID intercept). A detector that times
sequences of rare instructions and compares against a published floor
can detect the presence of ANY hypervisor at this layer.

**What the attacker can do:** amortize expensive intercepts (don't
intercept CPUID unless necessary; shadow MSR reads directly in the
VMCB rather than exiting). A minimum-intercept HV only pays for
VMMCALL, which the attacker controls the frequency of.

**Residual signal:** a timing delta that is statistically different
from a known-bare-metal floor on the same CPU. hv_probe collects
baseline + loaded floors and reports the delta.

### 4.2 SMM / NMI shape

[TBD measure. NMI handlers run in a context the HV must be aware of;
if the HV doesn't correctly expose certain state to a ring-0 NMI
handler, the NMI stack frame has visible inconsistencies.]

---

## 5. Caller-identity surface (stack walk)

The attacker has no legitimate thread of their own (code runs in
VMEXIT handlers, context-saved by SVM on the guest thread's stack).
Detection via PsSetLoadImageNotifyRoutine and friends would miss them
entirely. BUT: if the attacker takes any opportunity to inject code
that runs on a legitimate guest thread (e.g., stack-pivot to a
callback), a stack walk of that thread will have a return address
outside any loaded module's extent.

**Attacker's hiding:** don't inject into guest threads. Keep all
attacker code strictly inside VMEXIT handlers.

**Residual signal:** NONE if the attacker is disciplined about
VMEXIT-only execution. A detector using stack-walk-based heuristics
catches nothing. This is a shortcoming of the detector, not the
attacker; defenders should note that stack-walk-based module coverage
checks are less valuable against a disciplined attacker than against a
historical manual-mapper that ran DPCs.

---

## Table of signals (summary)

| Surface | Historical | Modern stealth HV | Residual defender signal |
|---|---|---|---|
| Pool tag census | Visible | Zero | Contig block size signal (needs kernel enumerator) |
| PsLoadedModuleList | Entry present | Absent | None directly; cross-ref with other lists |
| MmUnloadedDrivers | Entry in FIFO | Scrubbed | Pre-scrub snapshot window |
| PiDDBCache / HashBucket (CI) | BYOVD entry | Scrubbed | Pre-scrub snapshot window + DefSvc telemetry |
| WdFilter RuntimeDriversList | BYOVD entry | Scrubbed | Pre-scrub window + cloud telemetry |
| RWX / RX kernel pages | Attacker's code visible | R+NX via guest-PT flip | None directly; cross-ref with module memory consistency |
| Guest-visible content of attacker's frames | Attacker's bytes | Decoy driver bytes | Content cross-check (physmap vs. NPT T1) |
| Time delta on rare instructions | Full intercept cost | Minimum intercept cost | Statistical floor comparison |
| Stack walk | Return address in attacker | No attacker thread | None if attacker is VMEXIT-disciplined |

---

## References

- Alex Ionescu et al., *Windows Kernel Internals* (multiple editions).
- loldrivers.io — Living Off The Land Drivers catalogue.
- Microsoft Vulnerable Driver Blocklist (public rev history).
- Prior kdmapper-family stealth analyses on UnknownCheats /
  anti-cheat-research forums (cited inline where applicable).
- AMD APM Vol 2 §15 (SVM intercepts), §15.25 (NPT).
- Intel SDM Vol 3 §25 (VT-x), §28 (EPT) — included for comparison with
  Intel-family implementations not covered here.

---

## Status and roadmap

Draft. Sections 2.3, 2.4, 3.1 residual-signal measurements, 4.1 numeric
floors, 4.2 SMM/NMI shape are "[TBD measure]" — these land once
`hv_probe` has run baseline + loaded on the author's reference hardware
and the deltas are recorded.

Next version will include:
- Full numeric floors for all timing measurements.
- A cross-build comparison (19041, 22000, 22631, 26100) once hv_probe
  has runs on each.
- Cross-vendor comparison (AMD SVM-based reference vs. Intel VT-x
  equivalent, which is not yet implemented).
