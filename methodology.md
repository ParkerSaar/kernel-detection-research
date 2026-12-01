# Methodology

## Goal

Produce a measurement-backed catalogue of detection surfaces for a
specific class of attacker-side technique: unsigned kernel code
execution achieved via manual-mapping through a BYOVD, with the
attacker's code running primarily in a stealth-oriented AMD-V (SVM) or
Intel VT-x hypervisor rather than a persistent kernel driver.

The catalogue entries claim what a defender can and cannot detect.
Those claims must be derived from live measurement against a
reference implementation that exercises every documented stealth
technique the catalogue analyzes, not estimated from prior art.

## Why build a reference implementation

Published detection research tends to cite the next-to-last
generation of attacker tooling. kdmapper (public manual-mapper,
2018–2022) leaves pool entries, PiDDBCache rows, and MmUnloadedDrivers
slots by default; the detection catalogues of that era catch it.

Modern iterations of the same technique eliminate most of those
signals. A detection catalogue that cites kdmapper-era signals as
present on modern attacker tooling is wrong in the pessimistic
direction — it tells defenders to look where there's nothing to find,
which both wastes detection budget and creates a false sense that
"we've covered it."

A reference implementation that actually implements the modern
primitive set produces defensible measurements of what IS still
detectable after disciplined scrubbing. That's the research
contribution.

## Scope boundaries

- All measurement is on the author's own test hardware. No measurements
  are made against production systems the author doesn't own.
- No measurement is made against commercial anti-cheat deployments or
  EDR products the author doesn't have authorization to probe. The
  detection-surface analysis is about *what signals remain*, independent
  of which specific detector is looking for them.
- No novel BYOVD vulnerabilities are disclosed. Every driver referenced
  in the lifecycle study is from the public loldrivers.io catalogue,
  and every CVE cited has been assigned and published.
- No PatchGuard / HVCI / CI bypass that isn't in public prior art is
  developed here. The reference implementation uses documented BYOVD
  patterns that already exist in loldrivers.io.
- The reference implementation itself is not open-source. See
  "What is NOT in this repo" in the portfolio README for the reason.

## Measurement protocol

### Step 1: Baseline

1. Clean install of Windows 11 (26100) on reference hardware.
2. Install the EDR / anti-cheat product under test, if applicable.
3. Reboot.
4. Run `hv_probe baseline baseline.json`.
5. Record wall-clock timestamp, microcode revision, OS build + revision,
   enabled security features (HVCI, VBS, Credential Guard).

### Step 2: Load

1. Install the BYOVD + attacker payload via the documented path for
   the implementation under test.
2. Wait for all documented scrub operations to complete (the attacker
   runs its own scrubbers; wait for them).
3. Reboot (for implementations that re-arm on boot).
4. Run `hv_probe measure loaded.json`.

### Step 3: Compare

1. `hv_probe compare baseline.json loaded.json` produces a per-check
   delta table.
2. For every check with a non-zero delta: record which detection
   surface it corresponds to in the catalogue.
3. Attribute each delta either to:
   - The attacker's presence (signal).
   - Legitimate OS state change between measurement runs (noise — e.g.,
     a Windows Update that landed between baseline and load).
   - Hardware variability (microcode frequency scaling, SMT
     interference).

### Reproducibility

Every measurement is captured with enough state to re-run:
- OS build + revision number + ME/microcode version.
- EDR product + version.
- CPU model + firmware timing settings.
- `hv_probe` binary hash.

The baseline / loaded JSON files are retained alongside the catalogue
entries.

## Ethical considerations

The author builds a reference implementation that would be classified
as "offensive tooling" by many bug bounty rules. This is done
specifically to drive defender-side measurement. To mitigate:

- The reference implementation code is not published.
- The reference implementation is not operated against any system
  outside the author's own test hardware.
- No measurement is performed against a commercial AC product in
  deployment. Detection-surface claims are about the attacker-side
  technique, not about any specific detector.
- The author does not distribute any binary of the reference
  implementation.

The question of "could someone reproduce the attacker side from the
catalogue?" is intentionally handled asymmetrically. The catalogue
documents the TECHNIQUES at the level a detection engineer needs
(what signal they leave), not at the level an attacker would need
(exact opcodes, exact bringup sequence, exact scrub addresses on
every OS build). A defender reading the catalogue learns what to look
for. An attacker reading the catalogue learns nothing they didn't
already know from public prior art — the techniques covered here are
all documented in public forums, published papers, and commodity
manual-mapping tools.

## Disclosure

Where the catalogue identifies a detection surface that Microsoft or
the relevant EDR vendors appear not to be using today, the author
will:

1. Confirm the surface via independent measurement.
2. Reach out to Microsoft MSRC and / or the relevant vendor's
   security contact before publishing the catalogue entry.
3. Give the vendor a reasonable window (typically 90 days) to
   implement detection before the entry is published with reproduction
   details.

Catalogue entries for surfaces already in common use by public
detection tools (PE-Sieve, Capa, PchunterTool, publicly-known EDR
heuristics) are published without a disclosure hold.
