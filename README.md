# Kernel Detection Research

Measurement and documentation of detection surfaces for manual-mapped unsigned
kernel code on Windows 11, with a focus on the signals a defender's EDR or
anti-cheat pipeline can key on to identify hypervisor-level code hiding and
bring-your-own-vulnerable-driver (BYOVD) bootstrap patterns.

## Why

Published research on manual-mapping detection has focused on individual
primitives (pool-tag census, MmUnloadedDrivers, PiDDBCache, WdFilter). What's
missing is a **systematic, measured** inventory of detection surfaces against
a modern reference implementation that has already closed the obvious
primitives — so defenders have something to key on even when the attacker is
no longer leaving the historical signals.

This project builds the attacker-side reference implementation specifically
so the defender-side measurements are grounded in reality, not prior art.

## Contents

- **`hv_probe/`** — ring-3 measurement harness. Collects a baseline on a
  clean boot, re-runs after the reference hypervisor is loaded, reports
  every kernel-visible signal that moved. See `hv_probe/README.md`.
- **`whitepapers/detection-surfaces.md`** — the detection-vector catalogue.
  Each entry: *what moves*, *attacker cost to hide it*, *defender cost to
  key on the residual*.
- **`whitepapers/byovd-lifecycle.md`** — comparative BYOVD lifecycle trace
  study. iqvw64e vs modern alternatives from loldrivers.io.
- **`methodology.md`** — measurement protocol and threat model.

## What is NOT in this repo

The attacker-side hypervisor itself is not open-source. The research
depends on having a working reference implementation available for
measurement, but publishing the implementation as code would convert a
defensive research project into a distribution of offensive tooling. The
whitepapers document the techniques at the level a detection engineer
needs — *what signal they leave*, not *how to reproduce them exactly*.
Readers who want to replicate the hypervisor-side measurement end have
enough detail in the whitepapers + `hv_probe` to build their own
instrumented reference.

## Scope boundaries

- All measurement is on the author's own test hardware.
- No measurement is performed against commercial anti-cheat deployments
  the author doesn't have authorization to probe. The detection surfaces
  are documented against the attacker-side techniques, not against
  specific vendors' detection pipelines.
- No vulnerabilities in CI / PG / HVCI are disclosed here. Vulnerable-
  driver references cite the public loldrivers.io catalogue, and no
  novel 0-day driver exploits are included.

## Author

Parker Saar, undergraduate cybersecurity, University of Nebraska Omaha
[LinkedIn](https://www.linkedin.com/in/parker-saar-b17235336/)

## License

MIT for `hv_probe`. Whitepapers are CC-BY-4.0.
