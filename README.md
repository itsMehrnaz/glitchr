# glitchr

A small software fault-injection simulator, written in Rust on top of the [Unicorn](https://www.unicorn-engine.org/) CPU emulator. It runs a short machine-code routine, skips one instruction at a time, and reports whether the skip lets the routine reach a state it should not reach.

**Status: early prototype.** Instruction skip is implemented for one hard-coded ARM routine. Bit-flip faults, other targets and automatic classification are planned, not done (see [Roadmap](#roadmap)).

## Why

Many countermeasures against fault injection protect one path, for example data, and leave another, for example instruction fetch, open. A glitch that skips a single instruction can turn a failed check into a successful one. This project is a first step toward a tool that shows, for a given piece of code, which instructions are such weak points. I am building it to learn the area and as a base for a research direction on protection coverage in processors and microcontrollers.

## What it does now

The target is a 5-instruction ARM (32-bit, little-endian) routine placed in `src/main.rs`:

```
0x1000: mov r0, #0
0x1004: cmp r1, #22
0x1008: bne 0x1010
0x100C: mov r0, #1      ; reached only if r1 == 22 ("access granted")
0x1010: nop
```

`r1` is the input. `r0 = 1` means "access granted". The program:

1. runs the routine once without a fault (golden run);
2. runs it again three times, each time skipping one of the instructions at `0x1000`, `0x1004`, `0x1008` (a code hook moves the program counter past the instruction);
3. prints `[VULNERABLE]` if the faulted run ends with `r0 == 1`, otherwise `[SAFE]`.

## Build and run

Needs Rust 1.85 or newer (the crate uses edition 2024). The `unicorn-engine` crate builds the Unicorn C library, so a C compiler and CMake may also be needed.

```bash
git clone https://github.com/itsMehrnaz/glitchr
cd glitchr
cargo run
```

The program asks for `r1` on standard input before every run (four times). **Enter a value that is not 22** (for example `5`) each time. The routine should deny access for that input, so any `[VULNERABLE]` line means a skipped instruction granted access it should not have.

## Known limitations

- One hard-coded routine; no way yet to load your own binary.
- Only instruction skip. The bit-flip fault model is not implemented.
- The verdict is simply `r0 == 1`. It is not compared with the golden run, so entering 22 as input makes every run look vulnerable.
- Input is typed by hand on every run; there is no batch mode or report file.
- The Cargo package is still named `fault_sim`.

## Roadmap

- [ ] Compare each faulted run with the golden run and classify the outcome (no effect, detected, wrong result, access granted)
- [ ] Take the input and target from the command line instead of typing it
- [ ] Bit-flip faults on instruction encodings and registers
- [ ] Load a raw binary or ELF instead of the built-in routine
- [ ] More targets (RISC-V, Thumb)
- [ ] Machine-readable report (CSV/JSON) for a whole campaign

## Built with

Rust, [`unicorn-engine`](https://crates.io/crates/unicorn-engine) 2.1.5.
