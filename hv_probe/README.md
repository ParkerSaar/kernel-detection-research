# hv_probe

Measurement harness for the hypervisor's detection claims. For every
"would an EDR / anti-cheat catch us?" question in the detection-vector
catalogue, this tool measures the same thing on a real machine — twice,
once with no hypervisor loaded, once with it loaded — and reports
exactly which measurements moved.

It is deliberately **not** an anti-cheat and not a proof of
invisibility. It answers one question per check: *what does this cost
or look like on this box, and does the number change when a hypervisor
is present?*

## What it does not do

- No `vmrun`, no `vmlaunch`, no `vmload` / `vmsave`, no MSR writes, no
  physical memory access. The only privileged instruction it executes
  is a ring-3 `rdmsr`, whose worst case is a `#GP` it catches.
- Nothing here needs a driver or elevation. Ring-0-only measurements
  are recorded as `SKIP` with the reason, never approximated.
- It does not call any loldrivers.io driver.
- It does not load, install, or sign any binary of its own.

## What it measures

Grouped by check category; each measurement records a baseline value,
a "loaded" value, and the delta. The complete check list is in
`src/probe.h`.

### Arch
- CPU vendor / family / model / stepping
- SVM / VT-x availability (CPUID feature bits)
- EPT / NPT feature bits
- `IA32_EFER.SVME` read via guarded `rdmsr` (ring 3) — tells us whether
  SVM is enabled

### Timing
- RDTSC floor on a tight loop: minimum observed cycle count over N
  iterations, at thread priority high
- CPUID exit cost: RDTSC delta across CPUID with EAX pre-selected
- RDMSR exit cost (ring-3-safe MSRs only)
- `__ud2` / `#UD` cost — measures handler overhead

### Memory
- `NtQuerySystemInformation(SystemModuleInformation)` enumeration:
  module count, sorted by base address, delta flagged
- `NtQuerySystemInformation(SystemBigPoolInformation)` enumeration:
  pool-tag histogram, new tags flagged
- `NtQueryVirtualMemory` sweep of allocated regions in the current
  process (sanity check, not direct kernel signal)

### Risky
- Nothing in this category writes. The "risky" prefix is a historical
  naming artifact; these checks probe surfaces that could crash if
  misused (`rdmsr` on a reserved MSR, `cpuid` with a leaf that returns
  junk on certain microarches). Each is `__try` / `__except` guarded.

## Usage

```
hv_probe baseline <output.json>     # on a clean boot
# (install the HV under test out-of-band, reboot)
hv_probe measure <output.json>      # on the loaded boot
hv_probe compare <baseline.json> <loaded.json>
```

Output is JSON for scripted comparison. A human-readable `--summary`
mode is included for quick inspection.

## Interpreting the output

- A measurement that didn't move: that detection surface is not
  informative on this box.
- A measurement that moved: the magnitude matters more than the sign.
  A single-digit-cycle RDTSC floor delta is noise on most CPUs
  (frequency stepping, SMT interference). A hundred-cycle delta on a
  single rare instruction is real signal.
- A measurement that newly appears (e.g., a new pool tag): direct
  signal, warrants investigation.
- A measurement that disappears (e.g., a module in the baseline that
  isn't in the loaded set): the loaded boot's module list may have
  changed for unrelated reasons. Cross-check against a module
  diff from the baseline boot.

## Hardware caveats

- SMT: pin to a single logical core (`taskset`-equivalent on Windows)
  before measuring timing. Values across different cores vary.
- Frequency scaling: disable Turbo Boost / Core Performance Boost in
  firmware for repeatable timing floors.
- Microcode: timing-sensitive checks are microcode-dependent.
  Baseline and measurement must run on the same microcode revision.
- Virtualization-based security: HVCI / Credential Guard / etc. all
  add their own timing deltas and module presence. Baseline on a box
  with VBS as the attacker will see it, not with VBS disabled.

## License

MIT.
