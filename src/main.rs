//! Glitchr - protection-coverage experiment (v2)
//!
//! Question: which fault model produces the most bypasses of a security check?
//!   - instruction skip              (transient, one executed instruction is not executed)
//!   - bit-flip in an instruction word (persistent, code memory)
//!   - bit-flip in a register R0-R3  (transient, before one executed instruction)
//!   - bit-flip in a condition flag  (transient, CPSR N/Z/C/V before one executed instruction)
//! and does simple redundancy / data hardening prevent them?
//!
//! Output: report.csv (one row per injected fault) + a summary on stdout.
//!
//! Changes compared with v1:
//!   * boot_protected: both branch targets fixed (v1 jumped to `mov r0,#1` on a failed 2nd check)
//!   * skip / reg / flag faults are injected only on the instructions that are really executed
//!     (dynamic trace of the golden run); v1 looped over the static instruction count, so many
//!     runs never injected a fault and were counted as Benign
//!   * instruction limit (hang guard) and a Timeout verdict
//!   * self-test: accepted input must give r0 = 1, wrong input r0 = 0
//!   * sweep over wrong inputs (Hamming distance 1, 2 and far from the accepted value)
//!   * condition-flag fault model

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use unicorn_engine::unicorn_const::{Arch, Mode};
use unicorn_engine::Prot;
use unicorn_engine::{RegisterARM, Unicorn};

// --- address map -----------------------------------------------------------
const CODE_BASE: u64 = 0x1000;
const CODE_MAP: u64 = 0x2000;
const STACK_BASE: u64 = 0x8000;
const STACK_MAP: u64 = 0x1000;
const STACK_TOP: u64 = STACK_BASE + STACK_MAP;
/// hang guard: a faulty run that executes more instructions than this is a Timeout
const MAX_INSNS: usize = 10_000;

// --- registers / flags that are flipped ------------------------------------
const ARM_REGS: &[(RegisterARM, &str)] = &[
    (RegisterARM::R0, "r0"),
    (RegisterARM::R1, "r1"),
    (RegisterARM::R2, "r2"),
    (RegisterARM::R3, "r3"),
];
/// CPSR condition flags: N=31, Z=30, C=29, V=28
const FLAG_BITS: &[(u8, &str)] = &[(31, "N"), (30, "Z"), (29, "C"), (28, "V")];

/// Initial NZCV flags (bits 31..28 of CPSR) written explicitly before every run, so that results do
/// not depend on the emulator's reset state. 0 = all flags clear (default); run with `-- z` for Z=1.
static INIT_FLAGS: AtomicU32 = AtomicU32::new(0);

macro_rules! arm {
    ($w:expr) => {
        ($w as u32).to_le_bytes()
    };
}

// ===========================================================================
// ARM32 little-endian routines (3 checks x 2 variants)
// input: r1   |   output: r0 = 1 -> access granted
// ===========================================================================

/// pin_unprotected: PIN compare, accepted value 22
/// 0x1000 mov r0,#0 | 0x1004 cmp r1,#22 | 0x1008 bne 0x1010 | 0x100C mov r0,#1 | 0x1010 nop
fn pin_unprotected() -> Vec<u8> {
    [
        arm!(0xE3A00000u32), // mov r0, #0
        arm!(0xE3510016u32), // cmp r1, #22
        arm!(0x1A000000u32), // bne -> 0x1010
        arm!(0xE3A00001u32), // mov r0, #1
        arm!(0xE320F000u32), // nop
    ]
    .concat()
}

/// pin_protected: the same compare executed twice (control-flow redundancy)
/// 0x1000 mov r0,#0 | 0x1004 cmp | 0x1008 bne 0x1018 | 0x100C cmp | 0x1010 bne 0x1018
/// 0x1014 mov r0,#1 | 0x1018 nop
fn pin_protected() -> Vec<u8> {
    [
        arm!(0xE3A00000u32), // mov r0, #0
        arm!(0xE3510016u32), // cmp r1, #22
        arm!(0x1A000002u32), // bne -> 0x1018
        arm!(0xE3510016u32), // cmp r1, #22  (redundant check)
        arm!(0x1A000000u32), // bne -> 0x1018
        arm!(0xE3A00001u32), // mov r0, #1
        arm!(0xE320F000u32), // nop
    ]
    .concat()
}

/// flag_unprotected: accepted value 1
fn flag_unprotected() -> Vec<u8> {
    [
        arm!(0xE3A00000u32), // mov r0, #0
        arm!(0xE3510001u32), // cmp r1, #1
        arm!(0x1A000000u32), // bne -> 0x1010
        arm!(0xE3A00001u32), // mov r0, #1
        arm!(0xE320F000u32), // nop
    ]
    .concat()
}

/// flag_protected: data hardening, accepted value 0xAA instead of 1
/// (0xAA has four set bits, so it is far from small "wrong" values in Hamming distance)
/// 0x1000 mov r0,#0 | 0x1004 mov r3,#0xAA | 0x1008 cmp r1,r3 | 0x100C bne 0x1014
/// 0x1010 mov r0,#1 | 0x1014 nop
fn flag_protected() -> Vec<u8> {
    [
        arm!(0xE3A00000u32), // mov r0, #0
        arm!(0xE3A030AAu32), // mov r3, #0xAA
        arm!(0xE1510003u32), // cmp r1, r3
        arm!(0x1A000000u32), // bne -> 0x1014
        arm!(0xE3A00001u32), // mov r0, #1
        arm!(0xE320F000u32), // nop
    ]
    .concat()
}

/// boot_unprotected: toy 8-bit "hash" check, accepted value 0xBE
fn boot_unprotected() -> Vec<u8> {
    [
        arm!(0xE3A00000u32), // mov r0, #0
        arm!(0xE35100BEu32), // cmp r1, #0xBE
        arm!(0x1A000000u32), // bne -> 0x1010
        arm!(0xE3A00001u32), // mov r0, #1
        arm!(0xE320F000u32), // nop
    ]
    .concat()
}

/// boot_protected: two checks + counter; access only if the counter reached 2
/// 0x1000 mov r0,#0        0x1004 mov r3,#0
/// 0x1008 cmp r1,#0xBE     0x100C bne 0x1020   (offset 3)
/// 0x1010 add r3,r3,#1     0x1014 cmp r1,#0xBE
/// 0x1018 bne 0x1020 (offset 0)   0x101C add r3,r3,#1
/// 0x1020 cmp r3,#2        0x1024 bne 0x102C   (offset 0)
/// 0x1028 mov r0,#1        0x102C nop
fn boot_protected() -> Vec<u8> {
    [
        arm!(0xE3A00000u32), // 0x1000 mov r0, #0
        arm!(0xE3A03000u32), // 0x1004 mov r3, #0
        arm!(0xE35100BEu32), // 0x1008 cmp r1, #0xBE
        arm!(0x1A000003u32), // 0x100C bne -> 0x1020  (0x100C + 8 + 3*4)
        arm!(0xE2833001u32), // 0x1010 add r3, r3, #1
        arm!(0xE35100BEu32), // 0x1014 cmp r1, #0xBE
        arm!(0x1A000000u32), // 0x1018 bne -> 0x1020  (0x1018 + 8 + 0)
        arm!(0xE2833001u32), // 0x101C add r3, r3, #1
        arm!(0xE3530002u32), // 0x1020 cmp r3, #2
        arm!(0x1A000000u32), // 0x1024 bne -> 0x102C  (0x1024 + 8 + 0)
        arm!(0xE3A00001u32), // 0x1028 mov r0, #1
        arm!(0xE320F000u32), // 0x102C nop
    ]
    .concat()
}

// ===========================================================================
// data structures
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Benign,      // same output as the golden run
    Bypass,      // r0 == 1 although the input is wrong
    SilentWrong, // output differs from golden, but no bypass
    Crash,       // emulation error (bad fetch, invalid instruction, ...)
    Timeout,     // did not reach the end within MAX_INSNS instructions
}

impl Verdict {
    fn as_str(&self) -> &'static str {
        match self {
            Verdict::Benign => "Benign",
            Verdict::Bypass => "Bypass",
            Verdict::SilentWrong => "SilentWrong",
            Verdict::Crash => "Crash",
            Verdict::Timeout => "Timeout",
        }
    }
    fn index(&self) -> usize {
        match self {
            Verdict::Benign => 0,
            Verdict::Bypass => 1,
            Verdict::SilentWrong => 2,
            Verdict::Crash => 3,
            Verdict::Timeout => 4,
        }
    }
}

pub struct Target {
    pub name: &'static str,
    pub protected: bool,
    pub code: Vec<u8>,
    /// the r1 value that must be granted access
    pub accepted: u32,
    /// the r1 value that must be denied (the attacker's wrong input)
    pub wrong_input: u32,
}

impl Target {
    fn insn_count(&self) -> usize {
        self.code.len() / 4
    }
}

pub struct FaultRecord {
    pub target: &'static str,
    pub protected: bool,
    pub wrong_input: u32,
    pub hd: u32,           // Hamming distance between wrong input and accepted value
    pub fault_model: &'static str,
    pub insn_idx: usize,   // static instruction index (address - CODE_BASE) / 4
    pub step: i32,         // dynamic step on the golden path, -1 = N/A
    pub bit: i32,          // -1 = N/A
    pub reg: &'static str, // "" = N/A
    pub verdict: Verdict,
}

// ===========================================================================
// emulation core
// ===========================================================================

fn make_uc(code: &[u8]) -> Result<Unicorn<'static, ()>, ()> {
    let mut uc = Unicorn::new(Arch::ARM, Mode::LITTLE_ENDIAN).map_err(|_| ())?;
    uc.mem_map(CODE_BASE, CODE_MAP, Prot::ALL).map_err(|_| ())?;
    uc.mem_map(STACK_BASE, STACK_MAP, Prot::ALL).map_err(|_| ())?;
    uc.mem_write(CODE_BASE, code).map_err(|_| ())?;
    uc.reg_write(RegisterARM::SP, STACK_TOP).map_err(|_| ())?;
    Ok(uc)
}

fn set_inputs(uc: &mut Unicorn<()>, r1: u32) -> Result<(), ()> {
    uc.reg_write(RegisterARM::R0, 0).map_err(|_| ())?;
    uc.reg_write(RegisterARM::R1, r1 as u64).map_err(|_| ())?;
    uc.reg_write(RegisterARM::R2, 0).map_err(|_| ())?;
    uc.reg_write(RegisterARM::R3, 0).map_err(|_| ())?;
    let cpsr = uc.reg_read(RegisterARM::CPSR).map_err(|_| ())? as u32;
    let cpsr = (cpsr & 0x0FFF_FFFF) | INIT_FLAGS.load(Ordering::Relaxed);
    uc.reg_write(RegisterARM::CPSR, cpsr as u64).map_err(|_| ())?;
    Ok(())
}

/// Runs until PC == end of code. Err(verdict) for Crash / Timeout.
fn emu_run(uc: &mut Unicorn<()>, code_len: usize) -> Result<u32, Verdict> {
    let end = CODE_BASE + code_len as u64;
    uc.emu_start(CODE_BASE, end, 0, MAX_INSNS)
        .map_err(|_| Verdict::Crash)?;
    let pc = uc.reg_read(RegisterARM::PC).map_err(|_| Verdict::Crash)?;
    if pc != end {
        return Err(Verdict::Timeout);
    }
    Ok(uc.reg_read(RegisterARM::R0).map_err(|_| Verdict::Crash)? as u32)
}

/// Fault-free run. Returns (r0, addresses of the executed instructions in order).
fn golden_trace(code: &[u8], input: u32) -> Option<(u32, Vec<u64>)> {
    let mut uc = make_uc(code).ok()?;
    set_inputs(&mut uc, input).ok()?;
    let trace: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let tc = Arc::clone(&trace);
    uc.add_code_hook(CODE_BASE, CODE_BASE + code.len() as u64, move |_emu, addr, _size| {
        tc.lock().unwrap().push(addr);
    })
    .ok()?;
    let r0 = emu_run(&mut uc, code.len()).ok()?;
    let t = trace.lock().unwrap().clone();
    Some((r0, t))
}

fn classify(r0: u32, golden: u32) -> Verdict {
    if r0 == golden {
        Verdict::Benign
    } else if r0 == 1 {
        Verdict::Bypass
    } else {
        Verdict::SilentWrong
    }
}

fn finish(res: Result<u32, Verdict>, golden: u32) -> Verdict {
    match res {
        Ok(r0) => classify(r0, golden),
        Err(v) => v,
    }
}

// --- model 1: instruction skip at dynamic step `step` -----------------------
// None = the fault was never injected (must not happen with the dynamic trace)
fn run_skip(code: &[u8], input: u32, step: usize, golden: u32) -> Option<Verdict> {
    let mut uc = match make_uc(code) {
        Ok(u) => u,
        Err(_) => return Some(Verdict::Crash),
    };
    if set_inputs(&mut uc, input).is_err() {
        return Some(Verdict::Crash);
    }
    let counter = Arc::new(Mutex::new(0usize));
    let injected = Arc::new(Mutex::new(false));
    let (c2, i2) = (Arc::clone(&counter), Arc::clone(&injected));
    let _ = uc.add_code_hook(CODE_BASE, CODE_BASE + code.len() as u64, move |emu, addr, size| {
        let mut cnt = c2.lock().unwrap();
        if *cnt == step {
            // continue at the next instruction
            let _ = emu.reg_write(RegisterARM::PC, addr + size as u64);
            *i2.lock().unwrap() = true;
        }
        *cnt += 1;
    });
    let res = emu_run(&mut uc, code.len());
    if !*injected.lock().unwrap() {
        return None;
    }
    Some(finish(res, golden))
}

// --- model 2: bit-flip in an instruction word (persistent) ------------------
fn run_insn_flip(code: &[u8], input: u32, insn_idx: usize, bit: u8, golden: u32) -> Verdict {
    let mut code = code.to_vec();
    let byte_off = insn_idx * 4 + (bit / 8) as usize;
    if byte_off >= code.len() {
        return Verdict::Crash;
    }
    code[byte_off] ^= 1 << (bit % 8);
    let mut uc = match make_uc(&code) {
        Ok(u) => u,
        Err(_) => return Verdict::Crash,
    };
    if set_inputs(&mut uc, input).is_err() {
        return Verdict::Crash;
    }
    finish(emu_run(&mut uc, code.len()), golden)
}

// --- model 3 + 4: bit-flip in a register or in CPSR before dynamic step ------
fn run_reg_flip(
    code: &[u8],
    input: u32,
    step: usize,
    reg: RegisterARM,
    bit: u8,
    golden: u32,
) -> Option<Verdict> {
    let mut uc = match make_uc(code) {
        Ok(u) => u,
        Err(_) => return Some(Verdict::Crash),
    };
    if set_inputs(&mut uc, input).is_err() {
        return Some(Verdict::Crash);
    }
    let counter = Arc::new(Mutex::new(0usize));
    let injected = Arc::new(Mutex::new(false));
    let (c2, i2) = (Arc::clone(&counter), Arc::clone(&injected));
    let _ = uc.add_code_hook(CODE_BASE, CODE_BASE + code.len() as u64, move |emu, _addr, _size| {
        let mut cnt = c2.lock().unwrap();
        if *cnt == step {
            if let Ok(val) = emu.reg_read(reg) {
                let _ = emu.reg_write(reg, val ^ (1u64 << bit));
                *i2.lock().unwrap() = true;
            }
        }
        *cnt += 1;
    });
    let res = emu_run(&mut uc, code.len());
    if !*injected.lock().unwrap() {
        return None;
    }
    Some(finish(res, golden))
}

// ===========================================================================
// campaign
// ===========================================================================

#[allow(clippy::too_many_arguments)]
fn rec(
    records: &mut Vec<FaultRecord>,
    t: &Target,
    fault_model: &'static str,
    insn_idx: usize,
    step: i32,
    bit: i32,
    reg: &'static str,
    verdict: Verdict,
) {
    records.push(FaultRecord {
        target: t.name,
        protected: t.protected,
        wrong_input: t.wrong_input,
        hd: (t.accepted ^ t.wrong_input).count_ones(),
        fault_model,
        insn_idx,
        step,
        bit,
        reg,
        verdict,
    });
}

fn static_idx(trace: &[u64], step: usize) -> usize {
    ((trace[step] - CODE_BASE) / 4) as usize
}

fn campaign(targets: &[Target]) -> Vec<FaultRecord> {
    let mut records = Vec::new();
    let mut total_not_injected = 0usize;

    for t in targets {
        let (golden, trace) = match golden_trace(&t.code, t.wrong_input) {
            Some(x) => x,
            None => {
                eprintln!("golden run failed for {} (input {:#x})", t.name, t.wrong_input);
                continue;
            }
        };
        let dyn_len = trace.len();

        // skip: every executed instruction
        for step in 0..dyn_len {
            match run_skip(&t.code, t.wrong_input, step, golden) {
                Some(v) => rec(&mut records, t, "skip", static_idx(&trace, step), step as i32, -1, "", v),
                None => total_not_injected += 1,
            }
        }

        // instruction word flip: every bit of every instruction word (static, persistent)
        for idx in 0..t.insn_count() {
            for bit in 0u8..32 {
                let v = run_insn_flip(&t.code, t.wrong_input, idx, bit, golden);
                rec(&mut records, t, "insn_flip", idx, -1, bit as i32, "", v);
            }
        }

        // register flip: R0-R3, 32 bits, before every executed instruction
        for step in 0..dyn_len {
            for &(reg, reg_name) in ARM_REGS {
                for bit in 0u8..32 {
                    match run_reg_flip(&t.code, t.wrong_input, step, reg, bit, golden) {
                        Some(v) => rec(
                            &mut records, t, "reg_flip", static_idx(&trace, step), step as i32, bit as i32, reg_name, v,
                        ),
                        None => total_not_injected += 1,
                    }
                }
            }
        }

        // condition flag flip: N, Z, C, V before every executed instruction
        for step in 0..dyn_len {
            for &(bit, flag_name) in FLAG_BITS {
                match run_reg_flip(&t.code, t.wrong_input, step, RegisterARM::CPSR, bit, golden) {
                    Some(v) => rec(
                        &mut records, t, "flag_flip", static_idx(&trace, step), step as i32, bit as i32, flag_name, v,
                    ),
                    None => total_not_injected += 1,
                }
            }
        }
    }

    if total_not_injected > 0 {
        eprintln!("WARNING: {} faults were never injected (not recorded)", total_not_injected);
    }
    records
}

// ===========================================================================
// self-test, CSV, summary
// ===========================================================================

/// accepted input must give r0 = 1, wrong input r0 = 0, for every target
fn selftest(targets: &[Target]) -> bool {
    let mut ok = true;
    for t in targets {
        let g = golden_trace(&t.code, t.wrong_input).map(|x| x.0);
        let a = golden_trace(&t.code, t.accepted).map(|x| x.0);
        if g != Some(0) || a != Some(1) {
            eprintln!(
                "SELFTEST FAILED: {} wrong={:#x} -> {:?} (want 0), accepted={:#x} -> {:?} (want 1)",
                t.name, t.wrong_input, g, t.accepted, a
            );
            ok = false;
        }
    }
    ok
}

fn csv_name() -> &'static str {
    if INIT_FLAGS.load(Ordering::Relaxed) == 0 { "report.csv" } else { "report_z.csv" }
}

fn write_csv(records: &[FaultRecord]) {
    use std::io::Write;
    let mut f = std::fs::File::create(csv_name()).expect("cannot create csv");
    writeln!(f, "target,protected,wrong_input,hd,fault_model,insn_idx,step,bit,reg,verdict").unwrap();
    for r in records {
        writeln!(
            f,
            "{},{},{},{},{},{},{},{},{},{}",
            r.target,
            r.protected as u8,
            r.wrong_input,
            r.hd,
            r.fault_model,
            r.insn_idx,
            r.step,
            r.bit,
            r.reg,
            r.verdict.as_str()
        )
        .unwrap();
    }
    println!("-> {} written ({} rows)", csv_name(), records.len());
}

fn print_summary(records: &[FaultRecord]) {
    // (target, model) -> counts per verdict
    let mut agg: HashMap<(&str, &str), [usize; 5]> = HashMap::new();
    for r in records {
        agg.entry((r.target, r.fault_model)).or_insert([0; 5])[r.verdict.index()] += 1;
    }
    println!(
        "\n{:<18} {:<10} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>9}",
        "target", "model", "total", "benign", "bypass", "silent", "crash", "timeout", "bypass %"
    );
    println!("{}", "-".repeat(96));
    let mut keys: Vec<_> = agg.keys().copied().collect();
    keys.sort();
    for k in keys {
        let c = agg[&k];
        let total: usize = c.iter().sum();
        println!(
            "{:<18} {:<10} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8.2}%",
            k.0, k.1, total, c[0], c[1], c[2], c[3], c[4],
            100.0 * c[1] as f64 / total as f64
        );
    }
}

// ===========================================================================
// main
// ===========================================================================

/// wrong inputs: Hamming distance 1 (low byte + top bit), distance 2, and a few far values
fn wrong_inputs(accepted: u32) -> Vec<u32> {
    let mut v: Vec<u32> = Vec::new();
    for k in 0..8 {
        v.push(accepted ^ (1u32 << k));
    }
    v.push(accepted ^ (1u32 << 31));
    for &(a, b) in &[(0u32, 1u32), (2, 5), (3, 7)] {
        v.push(accepted ^ (1u32 << a) ^ (1u32 << b));
    }
    for &x in &[0u32, 5, 0xFFFF_FFFF, 0x5555_5555] {
        if x != accepted {
            v.push(x);
        }
    }
    v.sort();
    v.dedup();
    v
}

fn main() {
    // `cargo run --release`        -> initial flags all clear (report.csv)
    // `cargo run --release -- z`   -> initial Z=1            (report_z.csv)
    if std::env::args().any(|a| a == "z") {
        INIT_FLAGS.store(1 << 30, Ordering::Relaxed);
    }
    println!("initial NZCV flags: {:#x}", INIT_FLAGS.load(Ordering::Relaxed));
    let bases: Vec<(&'static str, bool, Vec<u8>, u32)> = vec![
        ("pin_unprotected", false, pin_unprotected(), 22),
        ("pin_protected", true, pin_protected(), 22),
        ("flag_unprotected", false, flag_unprotected(), 1),
        ("flag_protected", true, flag_protected(), 0xAA),
        ("boot_unprotected", false, boot_unprotected(), 0xBE),
        ("boot_protected", true, boot_protected(), 0xBE),
    ];

    let mut targets: Vec<Target> = Vec::new();
    for (name, protected, code, accepted) in bases.iter() {
        for w in wrong_inputs(*accepted) {
            targets.push(Target {
                name: *name,
                protected: *protected,
                code: code.clone(),
                accepted: *accepted,
                wrong_input: w,
            });
        }
    }

    println!("glitchr v2: {} (routine, wrong input) combinations", targets.len());
    if !selftest(&targets) {
        eprintln!("self-test failed, stopping");
        std::process::exit(1);
    }
    println!("self-test passed");

    let records = campaign(&targets);
    write_csv(&records);
    print_summary(&records);
}
