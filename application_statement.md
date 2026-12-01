# CVP Defense Access — Application Statement (Draft)

> Paste into the "Describe your security work" field of the Verification Portal.
> Review for accuracy before submitting. Nothing in this statement is claimed
> that isn't backed by real code/docs in this portfolio.

---

I am Parker Saar, an undergraduate cybersecurity student at the University
of Nebraska Omaha, researching **detection surfaces for manual-mapped unsigned
kernel code on Windows 11**. My work focuses on the signals a defender's EDR / anti-cheat
pipeline can use to identify hypervisor-level code hiding and bring-your-own-
vulnerable-driver (BYOVD) bootstrap patterns, and on measuring which of those
signals actually move on a real system when the technique is present versus
absent.

The research produces three artifacts:

1. **`hv_probe`** — a ring-3 measurement harness that collects a reproducible
   set of kernel-visible signals (pool census via SystemBigPoolInformation,
   loaded-module enumeration, `MmUnloadedDrivers` FIFO contents, WdFilter
   RuntimeDriversList, CI PiDDBCache / g_KernelHashBucketList, physical-
   memory range changes, HVCI blocklist state, timing deltas from a ring-3
   RDTSC / RDMSR floor, and other indicators). It records a baseline on a
   clean boot and a second measurement after an unsigned hypervisor is loaded
   via a vulnerable driver, then reports exactly which numbers moved. Nothing
   privileged is executed outside a user-mode `rdmsr` guarded by `__try` —
   the harness itself is passive.

2. **A detection-vector catalogue** covering the full stack of signals a
   defender can key on: pool-tag census (now zero for well-built MDL-mapped
   payloads, down from several entries in earlier manual-mapping prior art),
   non-image RWX kernel pages, Big Pool entries with no owning loaded module,
   loader forensic tables (PiDDBCache / g_KernelHashBucketList / WdFilter
   RuntimeDriversList / MmUnloadedDrivers / Amcache / ShimCache), stack-walk
   return addresses outside module ranges, NPT-visible page content changes,
   and timing deltas across SVM intercepts. Each entry includes *what moves*,
   *at what cost to the attacker to hide it*, and *how a detector could key
   on the residual signal*.

3. **A BYOVD lifecycle trace study** comparing Intel iqvw64e (the most widely-
   used BYOVD in the public manual-mapping literature, including kdmapper) to
   less-well-catalogued alternatives from loldrivers.io — including a
   primitive-shape analysis (physical R/W vs. allocator-wrapper vs. function-
   call primitive), cert / blocklist status, and the trace surface each driver
   leaves per load/unload cycle. Objective: document which transient-driver
   footprints EDR pipelines should treat as high-signal.

I built an instrumented stealth-oriented hypervisor specifically to drive
these measurements end-to-end. The hypervisor implements the techniques a
real attacker would use (NPT dual-tree ghost-mapping, host-private page-
table chains, page-tag-free contig allocation, BYOVD cleanup, forensic-
table scrubbing). This is a necessary research step: a detection-surface
claim that isn't derived from a live system against the actual technique
is speculation. Having the full attacker-side implementation lets me
measure signals directly rather than estimate them from prior art.

I use Claude across the full stack this research touches:

- **Windows kernel internals** — `PsLoadedModuleList`, `PiDDBCache` / `g_KernelHashBucketList`
  layout, `MmUnloadedDrivers` FIFO semantics, WdFilter minifilter structure,
  `SystemBigPoolInformation` / `SystemModuleInformation` semantics, pool-header
  layout across `ExAllocatePool2` / `MmAllocateContiguousMemory`, MDL semantics,
  physical-address translation, paging and large-page behavior, IRQL and
  dispatcher semantics.
- **Hypervisor development** — AMD-V (SVM) and Intel VT-x intercept dispatch,
  NPT / EPT page-table semantics, VMCB / VMCS layout, `vmrun` / `vmlaunch`
  entry-exit paths, TLB invalidation semantics, nested-paging page-walk cost,
  NMI / MCE / IPI delivery under virtualization, `TPR` and APIC virtualization,
  SVM intercept costs vs. VT-x intercept costs for timing analysis.
- **Windows security internals** — HVCI / VBS architecture, Code Integrity
  verification pipeline, Secure Kernel (SKCI) boundary, PatchGuard behavior
  (as publicly documented in Windows Internals and MSRC advisories), Credential
  Guard, `Hyper-V` root-partition isolation model, Secure Boot / DRTM chain.
- **Driver reverse engineering** — IOCTL dispatch analysis on BYOVD candidates
  from loldrivers.io, extracting primitive shape (physical R/W vs. allocator
  wrapper vs. function-call primitive), reading driver certificate chains and
  revocation status, analyzing undocumented driver metadata structures.
- **Detection engineering** — EDR / anti-cheat telemetry pipelines (kernel
  callbacks, `PsSetLoadImageNotifyRoutine` / `PsSetCreateProcessNotifyRoutine`
  / minifilter / ETW-TI / RegistryCallback surfaces), evaluating detection
  strategies against documented attacker techniques, reasoning about
  signal-to-noise and false-positive cost.
- **Measurement / analysis code** — writing the ring-3 `hv_probe` harness in
  C / C++, structured-exception `__try` / `__except` around `rdmsr` /
  `cpuid`, timing floors with `RDTSCP`, pinned-core measurement harnessing.
- **General secure kernel development** — defensive hypervisor concepts
  (memory introspection, control-flow integrity at the HV boundary, SLAT-based
  isolation of attacker payloads for analysis), discussing these in the
  design terms a practitioner would use.
- **Secure-development discussion** that the default safeguards sometimes
  decline to engage with even when the framing is clearly defensive.

I'd like Defense Access so the model doesn't false-positive on routine
kernel-internals discussion — e.g. "how does `nt!MmUnloadedDrivers` look
on 26100," "what does the pool-header layout for a `NonPagedPoolExecute`
`ExAllocatePool2` entry look like," "walk me through the handoff between
iqvw64e subop 0x19 and an `MmAllocateContiguousMemory`-backed block,"
"what's the NPT TLB-invalidation sequence after an attacker-mapped page is
split into R-X and R-W-X views," "which minifilter altitude ranges does
WdFilter claim and how does it enumerate load-image callbacks." These are
standard questions in detection-engineering, hypervisor-development, and
Windows-internals work, and show up directly in publicly documented tools
like PE-Sieve, Capa, PchunterTool, HyperDbg, and Hyper-V-Backdoor.

Research outputs will be published to [GITHUB URL] as the `hv_probe`
tool, the detection-vector catalogue, and the lifecycle trace study.

I understand the CVP Usage Policy continues to apply in full, that
Defense Access is scoped to detection engineering, vulnerability triage,
and research on systems I'm authorized to study, and that using the
model to develop offensive tooling targeting systems I don't have
authorization to test falls outside this tier.
