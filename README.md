# Glitchr

A small software fault-injection simulator. It runs ARM32 security checks in the
[Unicorn](https://www.unicorn-engine.org/) emulator and injects every single fault of four fault models (within the limits listed below), to see
which software countermeasures actually stop a bypass.

> **Scope.** Six hand-written routines, single faults, ARM32 only, no hardware validation.
> The results show patterns. They are not a general ranking of countermeasures.

## What it does

Each routine checks an input in `r1` and sets `r0 = 1` to grant access, `r0 = 0` otherwise.
Glitchr attacks it with a *wrong* input and counts how often one injected fault makes the check grant access (a **bypass**).

| Fault model | What is injected |
| --- | --- |
| `skip` | one executed instruction is not executed |
| `insn_flip` | one bit of one instruction word in code memory is flipped |
| `reg_flip` | one bit of R0-R3 is flipped before one executed instruction |
| `flag_flip` | one of the N, Z, C, V flags is flipped before one executed instruction |

Verdicts: `Benign`, `Bypass`, `SilentWrong`, `Crash`, `Timeout`.

Three checks, each in an unprotected and a protected variant:

| Check | Protected variant uses |
| --- | --- |
| `pin` | the compare and branch executed twice (redundancy) |
| `flag` | a constant with a large Hamming distance (0xAA) instead of 1 (data hardening) |
| `boot` | two compares increment a counter, access only if the counter is 2 (counter) |

Faults on `skip`, `reg_flip` and `flag_flip` are injected only on instructions that the fault-free run really executes
(taken from a golden trace). Every routine is attacked with 14-16 wrong inputs (Hamming distance 1, 2 and far values),
giving 94 combinations and **78,680 injected faults**.

## Results (all flags cleared at start)

Share of injected faults that produced a bypass, in %:

| Routine | skip | insn_flip | reg_flip | flag_flip |
| --- | --- | --- | --- | --- |
| pin, unprotected | 25.0 | 3.67 | 0.81 | 6.25 |
| pin, protected | **0.0** | 0.56 | 0.81 | **0.0** |
| flag, unprotected | 25.0 | 4.38 | 0.84 | 6.25 |
| flag, protected | 21.3 | 4.39 | 0.98 | 5.0 |
| boot, unprotected | 25.0 | 3.63 | 0.81 | 6.25 |
| boot, protected | 14.3 | 2.41 | **1.19** | 3.57 |

- Duplicating the check (`pin`) stops every single skip and flag flip.
- A high-Hamming-distance constant barely helps against skips: it protects the data, not the branch.
- In the counter scheme the final branch is still a single point of failure, and the counter register is a new target.
- No variant reduces register-flip bypasses.

![Bypass rate by fault model](docs/fig1_bypass_by_model.png)

*Figure: bypass rate per check and fault model, all flags clear at start.*

**Initial flags matter.** With `Z = 1` at start (which is what we observed in Unicorn's default state) skipping `cmp`
also bypasses, and the skip rate of the unprotected routines doubles from 25% to 50%. Both settings are reported,
see `results/`.

Technical report: [docs/Jalalifar_Glitchr_Technical_Report.pdf](docs/Jalalifar_Glitchr_Technical_Report.pdf)

## Run it

```bash
cargo run --release          # all flags cleared  -> report.csv
cargo run --release -- z     # Z = 1 at start     -> report_z.csv
```

Needs Rust and the `unicorn-engine` crate (see `Cargo.toml`). A self-test runs first: the accepted input must give
`r0 = 1` and every wrong input `r0 = 0`.

Analysis (pandas, matplotlib):

```bash
python3 analysis/analyze.py results/report.csv figs
```

## Output

`report.csv` has one row per injected fault:
`target, protected, wrong_input, hd, fault_model, insn_idx, step, bit, reg, verdict`.
`hd` is the Hamming distance between the wrong input and the accepted value; `step` is the dynamic step on the golden path.
The program writes the CSV files to the current directory; the committed copies are in `results/`.

## Layout

```
src/main.rs            simulator, routines, campaign, CSV and summary
analysis/analyze.py    tables and figures from the CSV files
results/               report.csv, report_z.csv, figs_flags_clear/, figs_z1/
docs/                  figures and the technical report (PDF)
```

## Known limitations

- Six small hand-written routines, not compiler output.
- Single faults only. Higher-order faults are future work.
- Protected variants use different techniques, so comparisons across checks are confounded.
- A large share of register-flip bypasses flips bit 0 of `r0`, the output register itself.
- Simulated faults are not validated on a physical glitcher.

## Related work

- B. Yuce, P. Schaumont, M. Witteman. *Fault attacks on secure embedded software: threats, design, and evaluation.* 2018. [arXiv:2003.10513](https://arxiv.org/abs/2003.10513)
- N. Moro et al. *Formal verification of a software countermeasure against instruction skip attacks.* 2014. [arXiv:1402.6461](https://arxiv.org/abs/1402.6461)
- M. Hoffmann, F. Schellenberg, C. Paar. *ARMORY: fully automated and exhaustive fault simulation on ARM-M binaries.* [arXiv:2105.13769](https://arxiv.org/abs/2105.13769)
- - K. Murdock, M. Thompson, D. Oswald. *FaultFinder: lightning-fast, multi-architectural fault injection simulation.* ASHES 2024. [ACM](https://dl.acm.org/doi/10.1145/3689939.3695788)
- N. Lentini et al. *InjectV: modeling fault injection attacks in RISC-V simulation environment.* 2026. [arXiv:2606.12011](https://arxiv.org/abs/2606.12011)

## License and author

MIT, see `LICENSE`. Written by Mehrnaz Jalalifar.

## Changelog

- **v2**: fixed branch targets in `boot_protected`; faults injected only on executed instructions; instruction limit and
  `Timeout` verdict; self-test; wrong-input sweep; flag-flip model; explicit initial flags.
- **v1**: first version (see git history).
