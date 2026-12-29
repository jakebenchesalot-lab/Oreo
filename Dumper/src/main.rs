#![allow(dead_code)]


mod oreo_data;
mod oreo_signatures;
mod oreo_structs;
mod hyperion;
mod external;
mod profile;

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use oreo_data::*;
use oreo_signatures::*;
use oreo_structs::*;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

#[inline]
fn decode_at(img: &[u8], rva: u64) -> Option<Instruction> {
    let off = usize::try_from(rva).ok()?;
    if off >= img.len() {
        return None;
    }
    let mut dec = Decoder::with_ip(64, &img[off..], rva, DecoderOptions::NONE);
    let ins = dec.decode();
    if ins.is_invalid() {
        None
    } else {
        Some(ins)
    }
}

#[inline]
fn instruction_length(img: &[u8], rva: u64) -> usize {
    decode_at(img, rva).map(|i| i.len()).unwrap_or(0)
}

fn norm_alnum(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for &c in s {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

fn lev_ratio(a: &[u8], b: &[u8]) -> f32 {
    let n = a.len();
    let m = b.len();
    if n == 0 || m == 0 {
        return 0.0;
    }
    let mut prev: Vec<u32> = (0..=m as u32).collect();
    let mut cur: Vec<u32> = vec![0; m + 1];
    for i in 1..=n {
        cur[0] = i as u32;
        let ca = a[i - 1];
        for j in 1..=m {
            let cost = if ca == b[j - 1] { 0 } else { 1 };
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    let d = prev[m];
    let mx = n.max(m) as f32;
    1.0 - d as f32 / mx
}

fn operand_shape(ins: &Instruction, k: u32) -> u16 {
    match ins.op_kind(k) {
        OpKind::Register => 1,
        OpKind::Memory => {
            let base = ins.memory_base();
            let bc = if base == Register::RIP {
                1
            } else if base == Register::RSP || base == Register::RBP {
                2
            } else if base == Register::None {
                0
            } else {
                3
            };
            let ic = if ins.memory_index() != Register::None { 1 } else { 0 };
            0x10 | (bc << 2) | ic
        }
        OpKind::Immediate8
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate32to64
        | OpKind::Immediate64 => 2,
        kind => {
            if matches!(
                kind,
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            ) {
                3
            } else {
                4
            }
        }
    }
}

fn insn_similarity(a: &Instruction, b: &Instruction) -> i32 {
    if a.mnemonic() != b.mnemonic() {
        return 0;
    }
    let mut s = 4i32;
    let n = a.op_count().min(b.op_count());
    for k in 0..n {
        if operand_shape(a, k) == operand_shape(b, k) {
            s += 1;
        }
    }
    if a.op_count() == b.op_count() {
        s += 1;
    }
    s
}

fn prologue_stats(img: &[u8], fn_start: u64, pat: &[u8]) -> (i32, i32, i32, i32) {
    if fn_start as usize >= img.len() || pat.is_empty() {
        return (0, 0, 0, 0);
    }
    let mut pdec = Decoder::with_ip(64, pat, 0, DecoderOptions::NONE);
    let mut pat_ins: Vec<Instruction> = Vec::new();
    for _ in 0..32 {
        let ins = pdec.decode();
        if ins.is_invalid() {
            break;
        }
        pat_ins.push(ins);
    }
    if pat_ins.is_empty() {
        return (0, 0, 0, 0);
    }
    let s = fn_start as usize;
    let end = (s + pat.len() + 128).min(img.len());
    let mut cdec = Decoder::with_ip(64, &img[s..end], fn_start, DecoderOptions::NONE);
    let mut score = 0i32;
    let mut full = 0i32;
    let mut max_score = 0i32;
    for p in &pat_ins {
        max_score += 5 + p.op_count() as i32;
        let ci = cdec.decode();
        if ci.is_invalid() {
            break;
        }
        let is = insn_similarity(p, &ci);
        score += is;
        if is == 5 + p.op_count() as i32 {
            full += 1;
        }
    }
    (score, full, max_score, pat_ins.len() as i32)
}

fn prologue_similarity(img: &[u8], fn_start: u64, pat: &[u8]) -> (i32, i32) {
    let (s, f, _, _) = prologue_stats(img, fn_start, pat);
    (s, f)
}

fn table_entry_rva(img: &[u8], table_start: u64, index: usize) -> Option<u64> {
    let pos = table_start as usize + index * 5;
    if pos + 5 > img.len() {
        return None;
    }
    Some(u32::from_le_bytes([img[pos], img[pos + 1], img[pos + 2], img[pos + 3]]) as u64)
}

fn table_find_index(img: &[u8], table_start: u64, table_count: usize, value: u64) -> Option<usize> {
    let mut lo = 0usize;
    let mut hi = table_count;
    while lo < hi {
        let mid = (lo + hi) / 2;
        let v = table_entry_rva(img, table_start, mid)?;
        if v < value {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if let Some(v) = table_entry_rva(img, table_start, lo) {
        if v == value {
            return Some(lo);
        }
    }
    None
}

fn table_prologue_ratio(d: &Dumper, qual: &str, v: u64) -> (i32, i32, i32) {
    let mut best = (0i32, 0i32, 0i32);
    for row in K_SIG_ROWS {
        if row.qual != qual || row.kind != 0 || row.len == 0 {
            continue;
        }
        let off = row.off as usize;
        let len = row.len as usize;
        if off + len > K_SIG_BYTES.len() {
            continue;
        }
        let (score, full, max_score, npat) =
            prologue_stats(&d.img, v, &K_SIG_BYTES[off..off + len]);
        if max_score <= 0 || npat < 2 {
            continue;
        }
        let key = (
            (score as i64 * 1000 / max_score as i64) as i32,
            full,
            score,
        );
        if key.0 > best.0 || (key.0 == best.0 && key.1 > best.1) {
            best = key;
        }
    }
    best
}

fn table_candidate_valid(d: &Dumper, qual: &str, v: u64) -> bool {
    let (ratio, full, _) = table_prologue_ratio(d, qual, v);
    ratio >= 800 && full >= 2
}

fn table_resolve_candidate(
    d: &Dumper,
    qual: &str,
    table_start: u64,
    table_count: usize,
    index: usize,
    deltas: &[i64],
) -> Option<u64> {
    let mut best: Option<(i32, i32, i32, i32, u64)> = None;
    for &delta in deltas {
        let j = index as i64 + delta;
        if j < 0 || j as usize >= table_count {
            continue;
        }
        let v = match table_entry_rva(&d.img, table_start, j as usize) {
            Some(x) if x >= d.code_lo && x < d.code_hi => x,
            _ => continue,
        };
        let (ratio, full, score) = table_prologue_ratio(d, qual, v);
        let score_key = ratio + if delta == 0 { 1 } else { 0 };
        let key = (score_key, full, score);
        if best.map(|(br, bf, bs, _, _)| key > (br, bf, bs)).unwrap_or(true) {
            best = Some((score_key, full, score, ratio, v));
        }
    }
    let (_, full, _, ratio, v) = best?;
    if ratio >= 800 && full >= 2 {
        Some(v)
    } else {
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct SemTok {
    mnem: u16,
    ops: u32,
    nops: u8,
    detail: u64,
    regs: u64,
}

fn sem_regs(ins: &Instruction) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut any = false;
    for k in 0..ins.op_count().min(4) {
        match ins.op_kind(k) {
            OpKind::Register => {
                any = true;
                let r = ins.op_register(k) as u64;
                h ^= r.wrapping_mul(0x9e3779b97f4a7c15);
                h = h.rotate_left(17).wrapping_mul(0x100000001b3);
            }
            OpKind::Memory => {
                any = true;
                let base = ins.memory_base() as u64;
                let index = ins.memory_index() as u64;
                h ^= base.wrapping_mul(0x9e3779b97f4a7c15);
                h = h.rotate_left(17).wrapping_mul(0x100000001b3);
                h ^= index.wrapping_mul(0x94d049bb133111eb);
                h = h.rotate_left(17).wrapping_mul(0x100000001b3);
            }
            _ => {}
        }
    }
    if any {
        h
    } else {
        0
    }
}

fn sem_detail(ins: &Instruction) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for k in 0..ins.op_count().min(4) {
        match ins.op_kind(k) {
            OpKind::Memory => {
                if ins.memory_base() != Register::RIP {
                    let d = ins.memory_displacement64() as u64;
                    h ^= d.wrapping_mul(0x9e3779b97f4a7c15);
                    h = h.rotate_left(13).wrapping_mul(0x100000001b3);
                }
            }
            OpKind::Immediate8
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate32to64
            | OpKind::Immediate64 => {
                if let Ok(v) = ins.try_immediate(k) {
                    h ^= (v as u64).wrapping_mul(0x9e3779b97f4a7c15);
                    h = h.rotate_left(13).wrapping_mul(0x100000001b3);
                }
            }
            _ => {}
        }
    }
    if h == 0xcbf29ce484222325u64 {
        0
    } else {
        h
    }
}

fn sem_op(ins: &Instruction, k: u32) -> u8 {
    match ins.op_kind(k) {
        OpKind::Register => {
            let rv = ins.op_register(k) as u32;
            if (1..=76).contains(&rv) {
                1
            } else {
                2
            }
        }
        OpKind::Memory => {
            let base = ins.memory_base();
            let bc = if base == Register::RIP {
                1
            } else if base == Register::RSP || base == Register::RBP {
                2
            } else if base == Register::None {
                3
            } else {
                4
            };
            let ic = if ins.memory_index() != Register::None { 1 } else { 0 };
            let ms = match ins.memory_size() as u32 {
                0 => 0,
                1 => 1,
                2 => 2,
                4 => 3,
                8 => 4,
                10 => 5,
                16 => 6,
                _ => 7,
            };
            0x10 | (bc << 2) | ic | (ms << 4)
        }
        OpKind::Immediate8
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate32to64
        | OpKind::Immediate64 => 0x80,
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => 0x81,
        _ => 0x82,
    }
}

fn sem_tok(ins: &Instruction) -> SemTok {
    let n = ins.op_count().min(4);
    let mut ops = 0u32;
    for k in 0..n {
        ops |= (sem_op(ins, k) as u32) << (k * 8);
    }
    SemTok {
        mnem: ins.mnemonic() as u16,
        ops,
        nops: ins.op_count() as u8,
        detail: sem_detail(ins),
        regs: sem_regs(ins),
    }
}

fn sem_pattern(off: usize, len: usize) -> Vec<SemTok> {
    let mut out = Vec::new();
    if off + len > K_SIG_BYTES.len() {
        return out;
    }
    let mut dec = Decoder::with_ip(64, &K_SIG_BYTES[off..off + len], 0, DecoderOptions::NONE);
    for _ in 0..96 {
        let ins = dec.decode();
        if ins.is_invalid() {
            break;
        }
        if matches!(ins.mnemonic(), Mnemonic::Int3 | Mnemonic::Nop) {
            continue;
        }
        out.push(sem_tok(&ins));
    }
    out
}

fn sem_hash(toks: &[SemTok]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    toks.hash(&mut h);
    h.finish()
}

fn sem_shape_eq(a: &SemTok, b: &SemTok) -> bool {
    a.mnem == b.mnem && a.ops == b.ops && a.nops == b.nops
}

fn sem_compare(pat: &[SemTok], cand: &[SemTok]) -> (i32, i32, i32, i32) {
    let n = pat.len().min(cand.len());
    let mut w = 0i32;
    let mut maxw = 0i32;
    let mut full = 0i32;
    let mut dm = 0i32;
    for i in 0..n {
        let ed = if pat[i].detail != 0 { 1 } else { 0 };
        let er = if pat[i].regs != 0 { 1 } else { 0 };
        maxw += 2 + ed + er;
        if sem_shape_eq(&pat[i], &cand[i]) {
            w += 2;
            full += 1;
            if ed != 0 && pat[i].detail == cand[i].detail {
                w += 1;
                dm += 1;
            }
            if er != 0 && pat[i].regs == cand[i].regs {
                w += 1;
                dm += 1;
            }
        } else if pat[i].mnem == cand[i].mnem {
            w += 1;
        }
    }
    (w, maxw, full, dm)
}

fn pattern_mem_disp(row: &SigRow) -> Option<u64> {
    let off = row.off as usize;
    let len = row.len as usize;
    let d = row.delta;
    if d < 0 || off + len > K_SIG_BYTES.len() || d as usize >= len {
        return None;
    }
    let start = off + d as usize;
    let mut dec = Decoder::with_ip(64, &K_SIG_BYTES[start..off + len], 0, DecoderOptions::NONE);
    let ins = dec.decode();
    if ins.is_invalid() {
        return None;
    }
    for k in 0..ins.op_count() {
        if ins.op_kind(k) == OpKind::Memory && ins.memory_base() != Register::RIP {
            return Some(ins.memory_displacement64());
        }
    }
    None
}

struct SemHit {
    is_r: bool,
    qual: &'static str,
    value: u64,
    full: i32,
    expected: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RvaClass {
    PdataStart,
    FunctionEntry,
    PdataInterior,
    CodeUnlisted,
    Data,
    Invalid,
}

const MAX_LAY_OFFSET: u64 = 0x10_0000;

fn classify_rva(d: &Dumper, v: u64) -> RvaClass {
    if v < 0x1000 || v as usize >= d.img.len() {
        return RvaClass::Invalid;
    }
    if v >= d.code_lo && v < d.code_hi {
        if d.is_pdata_start(v) {
            return RvaClass::PdataStart;
        }
        if d.is_function_entry(v) {
            return RvaClass::FunctionEntry;
        }
        match d.function_range(v) {
            Some((b, e)) if v >= b && v < e => RvaClass::PdataInterior,
            _ => {
                if decode_at(&d.img, v).is_some() {
                    RvaClass::CodeUnlisted
                } else {
                    RvaClass::Invalid
                }
            }
        }
    } else {
        RvaClass::Data
    }
}

fn valid_target(d: &Dumper, v: u64) -> bool {
    classify_rva(d, v) != RvaClass::Invalid
}

fn profile_valid_rva(d: &Dumper, v: u64) -> bool {
    matches!(
        classify_rva(d, v),
        RvaClass::PdataStart | RvaClass::FunctionEntry | RvaClass::Data
    )
}

fn lay_sane(row: &LayRow, v: u64, img_len: u64) -> bool {
    if row.kind == 2 {
        v >= 0x1000 && v < img_len
    } else {
        v <= MAX_LAY_OFFSET
    }
}

fn profile_valid_lay(d: &Dumper, row: &LayRow, v: u64) -> bool {
    lay_sane(row, v, d.img.len() as u64)
}

fn semantic_rva_ok(d: &Dumper, h: &SemHit) -> bool {
    match classify_rva(d, h.value) {
        RvaClass::PdataStart | RvaClass::FunctionEntry | RvaClass::Data => true,
        RvaClass::PdataInterior | RvaClass::CodeUnlisted => h.expected || h.full >= 4,
        RvaClass::Invalid => false,
    }
}

fn semantic_lay_strong(h: &SemHit) -> bool {
    h.expected || h.full >= 4
}

fn semantic_candidates(
    d: &Dumper,
    mscan: &MaskScan,
    b: &Bounds,
    table: Option<(u64, usize)>,
) -> Vec<SemHit> {
    let nr = K_SIG_ROWS.len();
    let nl = K_LAY_SIG_ROWS.len();
    let debug = std::env::var("OREO_SEM_DEBUG").is_ok();
    #[derive(Clone)]
    struct Job {
        is_r: bool,
        idx: usize,
        is_fn_start: bool,
        toks: Vec<SemTok>,
    }
    let mut r_qual_resolved: HashMap<&str, bool> = HashMap::new();
    for i in 0..nr {
        if !mscan.r_conf[i] && mscan.r_val[i].is_some() {
            r_qual_resolved.insert(K_SIG_ROWS[i].qual, true);
        }
    }
    let mut l_qual_resolved: HashMap<&str, bool> = HashMap::new();
    for i in 0..nl {
        if !mscan.l_conf[i] && mscan.l_val[i].is_some() {
            l_qual_resolved.insert(K_LAY_SIG_ROWS[i].qual, true);
        }
    }
    let mut jobs: Vec<Job> = Vec::new();
    for i in 0..nr {
        if mscan.r_conf[i] || mscan.r_val[i].is_some() {
            continue;
        }
        let r = &K_SIG_ROWS[i];
        if r_qual_resolved.get(r.qual).copied().unwrap_or(false) {
            continue;
        }
        if r.kind != 0 && r.kind != 4 {
            continue;
        }
        let toks = sem_pattern(r.off as usize, r.len as usize);
        if toks.len() >= 3 {
            jobs.push(Job { is_r: true, idx: i, is_fn_start: r.kind == 0, toks });
        }
    }
    for i in 0..nl {
        if mscan.l_conf[i] || mscan.l_val[i].is_some() {
            continue;
        }
        let r = &K_LAY_SIG_ROWS[i];
        if l_qual_resolved.get(r.qual).copied().unwrap_or(false) {
            continue;
        }
        let toks = sem_pattern(r.off as usize, r.len as usize);
        if toks.len() >= 3 {
            jobs.push(Job { is_r: false, idx: i, is_fn_start: false, toks });
        }
    }
    if jobs.is_empty() {
        return Vec::new();
    }
    let mut buckets: HashMap<u64, Vec<usize>> = HashMap::new();
    for (ji, j) in jobs.iter().enumerate() {
        let key = (j.toks[0].mnem as u64)
            | ((j.toks[1].mnem as u64) << 16)
            | ((j.toks[2].mnem as u64) << 32);
        buckets.entry(key).or_default().push(ji);
    }
    let mut best_w = vec![0i32; jobs.len()];
    let mut best_max = vec![1i32; jobs.len()];
    let mut best_full = vec![0i32; jobs.len()];
    let mut best_dm = vec![0i32; jobs.len()];
    let mut best_exp = vec![false; jobs.len()];
    let mut best_score = vec![0i32; jobs.len()];
    let mut best_addr = vec![0u64; jobs.len()];
    let expected_disp: Vec<Option<u64>> = jobs
        .iter()
        .map(|j| {
            if j.is_r {
                None
            } else {
                let row = &K_LAY_SIG_ROWS[j.idx];
                if row.kind == 2 {
                    pattern_mem_disp(row)
                } else {
                    None
                }
            }
        })
        .collect();

    let mut starts: Vec<u64> = Vec::new();
    if let Some((ts, tc)) = table {
        for i in 0..tc {
            if let Some(v) = table_entry_rva(&d.img, ts, i) {
                if v >= d.code_lo && v < d.code_hi {
                    starts.push(v);
                }
            }
        }
    }
    let pdata_starts: Vec<u64> = d.func_table.iter().map(|x| x.0).collect();
    let mut all_starts = starts;
    all_starts.extend(pdata_starts);
    all_starts.sort_unstable();
    all_starts.dedup();

    let mut toks: Vec<SemTok> = Vec::new();
    let mut addrs: Vec<u64> = Vec::new();
    let mut seen_fns: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for &st in &all_starts {
        if st < d.code_lo || st >= d.code_hi || !seen_fns.insert(st) {
            continue;
        }
        let (fb, fe) = match d.function_range(st) {
            Some((x, y)) => (x, y),
            None => (st, st + d.function_size(st, 0x40000)),
        };
        let eb = (fe as usize).min(d.img.len());
        let sb = (fb as usize).min(eb);
        if sb >= eb {
            continue;
        }
        toks.clear();
        addrs.clear();
        let mut dec = Decoder::with_ip(64, &d.img[sb..eb], fb, DecoderOptions::NONE);
        for _ in 0..16384 {
            let ins = dec.decode();
            if ins.is_invalid() {
                break;
            }
            if matches!(ins.mnemonic(), Mnemonic::Int3 | Mnemonic::Nop) {
                continue;
            }
            addrs.push(ins.ip());
            toks.push(sem_tok(&ins));
        }
        for i in 0..toks.len() {
            if i + 3 > toks.len() {
                break;
            }
            let key = (toks[i].mnem as u64)
                | ((toks[i + 1].mnem as u64) << 16)
                | ((toks[i + 2].mnem as u64) << 32);
            if let Some(list) = buckets.get(&key) {
                for &ji in list {
                    let j = &jobs[ji];
                    let plen = j.toks.len();
                    if i + plen > toks.len() {
                        continue;
                    }
                    let (w, maxw, full, dm) = sem_compare(&j.toks, &toks[i..i + plen]);
                    let mut exp = false;
                    let mut near_bonus = 0i32;
                    if let Some(e) = expected_disp[ji] {
                        let row = &K_LAY_SIG_ROWS[j.idx];
                        if let Some(v) = eval_sig(d, addrs[i] as usize, row) {
                            if v == e {
                                exp = true;
                                near_bonus = 200;
                            } else {
                                let dist = (v as i64 - e as i64).unsigned_abs();
                                near_bonus = if dist <= 0x40 {
                                    120
                                } else if dist <= 0x400 {
                                    80
                                } else if dist <= 0x4000 {
                                    40
                                } else {
                                    0
                                };
                            }
                        }
                    }
                    let ratio = w * 1000 / maxw.max(1);
                    let start_bonus = if j.is_fn_start && i == 0 { 50 } else { 0 };
                    let score = ratio + start_bonus + near_bonus;
                    let key = (exp, score, dm, full);
                    let old = (best_exp[ji], best_score[ji], best_dm[ji], best_full[ji]);
                    if key > old {
                        best_w[ji] = w;
                        best_max[ji] = maxw;
                        best_full[ji] = full;
                        best_dm[ji] = dm;
                        best_exp[ji] = exp;
                        best_score[ji] = score;
                        best_addr[ji] = addrs[i];
                    }
                }
            }
        }
    }
    if debug {
        for (ji, j) in jobs.iter().enumerate() {
            let ratio = best_w[ji] * 1000 / best_max[ji].max(1);
            if best_addr[ji] != 0 {
                let q = if j.is_r { K_SIG_ROWS[j.idx].qual } else { K_LAY_SIG_ROWS[j.idx].qual };
                eprintln!(
                    "sem_cand {} r={} idx={} n={} ratio={} score={} full={} dm={} exp={} addr={:x}",
                    q,
                    j.is_r,
                    j.idx,
                    j.toks.len(),
                    ratio,
                    best_score[ji],
                    best_full[ji],
                    best_dm[ji],
                    best_exp[ji],
                    best_addr[ji]
                );
            }
        }
    }
    let _ = b;
    let mut hits: Vec<SemHit> = Vec::new();
    for (ji, j) in jobs.iter().enumerate() {
        let ratio = best_w[ji] * 1000 / best_max[ji].max(1);
        if !j.is_r {
            if expected_disp[ji].is_some() {
                if !best_exp[ji]
                    && (ratio < 780 || best_full[ji] < 4 || j.toks.len() < 4)
                {
                    continue;
                }
            } else if ratio < 650 || (best_full[ji] < 4 && j.toks.len() >= 6) {
                continue;
            }
        } else if ratio < 720 || (best_full[ji] < 4 && j.toks.len() >= 6) {
            continue;
        }
        let addr = best_addr[ji];
        if addr == 0 {
            continue;
        }
        let row = if j.is_r { &K_SIG_ROWS[j.idx] } else { &K_LAY_SIG_ROWS[j.idx] };
        if let Some(v) = eval_sig(d, addr as usize, row) {
            if let Some(e) = expected_disp[ji] {
                if v != e && best_exp[ji] {
                    continue;
                }
            }
            hits.push(SemHit {
                is_r: j.is_r,
                qual: row.qual,
                value: v,
                full: best_full[ji],
                expected: best_exp[ji],
            });
        }
    }
    hits
}

fn find_name_table_ptr_fallback(d: &Dumper, intern_rva: u64) -> Option<u64> {
    let lo = d.code_lo as usize;
    let hi = (d.code_hi as usize).min(d.img.len());
    if lo + 16 >= hi || intern_rva == 0 {
        return None;
    }
    let mut call_globals: Vec<u64> = Vec::with_capacity(4);
    for pos in (lo + 7)..(hi.saturating_sub(5)) {
        if d.img[pos] != 0xE8 {
            continue;
        }
        let rel = i32::from_le_bytes([
            d.img[pos + 1],
            d.img[pos + 2],
            d.img[pos + 3],
            d.img[pos + 4],
        ]) as i64;
        if (pos as i64 + 5 + rel) as u64 != intern_rva {
            continue;
        }
        let lea = pos - 7;
        if d.img[lea] == 0x48
            && d.img[lea + 1] == 0x8D
            && d.img[lea + 2] == 0x0D
        {
            let disp = i32::from_le_bytes([
                d.img[lea + 3],
                d.img[lea + 4],
                d.img[lea + 5],
                d.img[lea + 6],
            ]) as i64;
            let g = pos as i64 + disp;
            if g > 0 && (g as usize) < d.img.len() {
                call_globals.push(g as u64);
            }
        }
    }
    if call_globals.is_empty() {
        return None;
    }
    for pos in lo..hi.saturating_sub(20) {
        if d.img[pos] != 0x0F
            || d.img[pos + 1] != 0x57
            || d.img[pos + 2] != 0xC9
            || d.img[pos + 3] != 0x66
            || d.img[pos + 4] != 0x0F
            || d.img[pos + 5] != 0x7F
            || d.img[pos + 6] != 0x0D
        {
            continue;
        }
        if d.img[pos + 11] != 0x48
            || d.img[pos + 12] != 0x89
            || d.img[pos + 13] != 0x35
            || d.img[pos + 18] != 0x89
            || d.img[pos + 19] != 0x35
        {
            continue;
        }
        let disp = i32::from_le_bytes([
            d.img[pos + 7],
            d.img[pos + 8],
            d.img[pos + 9],
            d.img[pos + 10],
        ]) as i64;
        let first_store = (pos + 11) as i64 + disp;
        if first_store <= 0 {
            continue;
        }
        let g = first_store as u64 + 0x40;
        if call_globals.contains(&g) {
            return Some(g);
        }
    }
    None
}

fn mem_rank(base: Register) -> i32 {
    if base == Register::RIP {
        0
    } else if base == Register::RSP {
        1
    } else if base == Register::RBP {
        2
    } else if base != Register::None {
        3
    } else {
        1
    }
}

fn get_displacement(ins: &Instruction) -> Option<(i64, Register)> {
    let mut best_rank = -1i32;
    let mut best: Option<(i64, Register)> = None;
    for k in 0..ins.op_count() {
        if ins.op_kind(k) != OpKind::Memory {
            continue;
        }
        let base = ins.memory_base();
        let rank = mem_rank(base);
        if rank > best_rank {
            best_rank = rank;
            best = Some((ins.memory_displacement64() as i64, base));
        }
    }
    best
}

fn get_data(img: &[u8], va: u64) -> Option<i64> {
    let ins = decode_at(img, va)?;
    for k in 0..ins.op_count() {
        if let Ok(v) = ins.try_immediate(k) {
            return Some(v as i64);
        }
    }
    None
}

fn call_target(img: &[u8], va: u64) -> u64 {
    let ins = match decode_at(img, va) {
        Some(i) => i,
        None => return 0,
    };
    if ins.mnemonic() != Mnemonic::Call || ins.op_count() < 1 {
        return 0;
    }
    match ins.op0_kind() {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {}
        _ => return 0,
    }
    let abs = ins.near_branch_target();
    if abs < img.len() as u64 {
        abs
    } else {
        0
    }
}

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[90m";
const CYAN: &str = "\x1b[36m";
const GREEN: &str = "\x1b[92m";
const YELLOW: &str = "\x1b[93m";
const RED: &str = "\x1b[91m";

#[cfg(windows)]
fn enable_vt() {
    extern "system" {
        fn GetStdHandle(n: u32) -> isize;
        fn GetConsoleMode(h: isize, mode: *mut u32) -> i32;
        fn SetConsoleMode(h: isize, mode: u32) -> i32;
    }
    unsafe {
        let h = GetStdHandle(0xfffffff5);
        if h == 0 || h == -1 {
            return;
        }
        let mut mode = 0u32;
        if GetConsoleMode(h, &mut mode) != 0 {
            let _ = SetConsoleMode(h, mode | 0x0004);
        }
    }
}

fn ansi_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = io::stdout().is_terminal();
        #[cfg(windows)]
        if on {
            enable_vt();
        }
        on
    })
}

fn styled(s: &str, code: &str) -> String {
    if ansi_enabled() {
        format!("{}{}{}", code, s, RESET)
    } else {
        s.to_string()
    }
}

fn ratio_style(n: usize, total: usize) -> &'static str {
    if total > 0 && n >= total {
        GREEN
    } else if n > 0 {
        YELLOW
    } else {
        RED
    }
}

struct Progress {
    total: u64,
    start: Instant,
    last: Instant,
    enabled: bool,
}

impl Progress {
    fn new(total: u64, enabled: bool) -> Self {
        let now = Instant::now();
        Progress {
            total: total.max(1),
            start: now,
            last: now,
            enabled,
        }
    }

    fn tick(&mut self, cur: u64, suffix: &str) {
        if !self.enabled {
            return;
        }
        let now = Instant::now();
        if now.duration_since(self.last).as_millis() < 80 {
            return;
        }
        self.last = now;
        self.draw(cur, suffix, false);
    }

    fn finish(&mut self, cur: u64, suffix: &str) {
        if self.enabled {
            self.draw(cur, suffix, true);
        }
    }

    fn draw(&self, cur: u64, suffix: &str, done: bool) {
        let cur = cur.min(self.total);
        let pct = if self.total > 0 {
            (cur as f64 * 100.0) / self.total as f64
        } else {
            100.0
        };
        let width = 26usize;
        let filled = ((pct / 100.0) * width as f64).round() as usize;
        let filled = filled.min(width);
        let mb = 1024.0 * 1024.0;
        let elapsed = self.start.elapsed().as_secs_f64();
        let line = if ansi_enabled() {
            let bar = format!(
                "{}[{}{}{}{}]{}",
                DIM,
                CYAN,
                "█".repeat(filled),
                DIM,
                "░".repeat(width - filled),
                RESET
            );
            format!(
                "    {} {:>5.1}%  {} {}  {} {} {}",
                bar,
                pct,
                styled(&format!("{:>6.1}", cur as f64 / mb), BOLD),
                styled(&format!("/{:.1} MB", self.total as f64 / mb), DIM),
                styled(&format!("{:>5.1}s", elapsed), CYAN),
                styled("│", DIM),
                suffix
            )
        } else {
            let bar = format!(
                "[{}{}]",
                "#".repeat(filled),
                "-".repeat(width - filled)
            );
            format!(
                "    {} {:5.1}% {:>6.1}/{:>6.1} MB {:>5.1}s {}",
                bar,
                pct,
                cur as f64 / mb,
                self.total as f64 / mb,
                elapsed,
                suffix
            )
        };
        if ansi_enabled() {
            print!("\r\x1b[2K{}", line);
        } else {
            print!("\r{:<120}", line);
        }
        let _ = io::stdout().flush();
        if done {
            println!();
        }
    }
}

struct Stage {
    start: Instant,
}

impl Stage {
    fn begin(num: usize, total: usize, title: &'static str) -> Self {
        Self::begin_at(num, total, title, Instant::now())
    }

    fn begin_at(num: usize, total: usize, title: &'static str, start: Instant) -> Self {
        println!();
        println!(
            "  {}  {}",
            styled(&format!("[{}/{}]", num, total), CYAN),
            styled(title, BOLD)
        );
        Stage { start }
    }

    fn elapsed(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    fn done(self, detail: &str) {
        println!(
            "  {} {}  {} {}",
            styled("✓", GREEN),
            styled(&format!("{:.2}s", self.elapsed()), GREEN),
            styled("·", DIM),
            detail
        );
    }
}

fn fmt_bytes(n: u64) -> String {
    if n >= 1024 * 1024 {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{} B", n)
    }
}

#[derive(Clone, Copy, Default)]
struct Slot {
    rva: u64,
    refs: i32,
    distinct: i32,
    confirmed: bool,
}

#[derive(Clone, Copy, Default)]
struct Resolved {
    rva: u64,
    refs: i32,
    distinct: i32,
    confirmed: bool,
}

struct Dumper {
    img: Vec<u8>,
    rdata: Vec<u8>,
    rdata_rva: u64,
    code_lo: u64,
    code_hi: u64,
    func_table: Vec<(u64, u64)>,
    imports: HashMap<u64, String>,
    data_refs: HashMap<u64, Vec<u64>>,
    anchored: HashMap<u64, Vec<u64>>,
    str_cache: HashMap<String, Vec<u64>>,
}

impl Dumper {
    fn is_pdata_start(&self, rva: u64) -> bool {
        matches!(self.function_range(rva), Some((b, _)) if b == rva)
    }

    fn is_function_entry(&self, rva: u64) -> bool {
        if rva < self.code_lo || rva >= self.code_hi.min(self.img.len() as u64) {
            return false;
        }
        if self.is_pdata_start(rva) {
            return true;
        }
        let i = rva as usize;
        rva & 0xF == 0
            && i >= 2
            && i < self.img.len()
            && self.img[i] != 0xCC
            && self.img[i - 1] == 0xCC
            && self.img[i - 2] == 0xCC
    }

    fn function_range(&self, va: u64) -> Option<(u64, u64)> {
        if self.func_table.is_empty() || va >= self.img.len() as u64 {
            return None;
        }
        let rva = va;
        let mut lo = 0usize;
        let mut hi = self.func_table.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.func_table[mid].0 <= rva {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return None;
        }
        let (b, e) = self.func_table[lo - 1];
        if rva >= e {
            None
        } else {
            Some((b, e))
        }
    }

    fn function_start(&self, va: u64, max_back: u64) -> u64 {
        if va >= self.img.len() as u64 {
            return 0;
        }
        if let Some((b, _)) = self.function_range(va) {
            return b;
        }
        let lowest = if va >= max_back { va - max_back } else { 0 };
        let mut e = va & !0xFu64;
        while e > lowest {
            let i = e as usize;
            if i >= 2
                && i < self.img.len()
                && self.img[i - 1] == 0xCC
                && self.img[i - 2] == 0xCC
                && self.img[i] != 0xCC
            {
                return e;
            }
            e -= 0x10;
        }
        0
    }

    fn function_size(&self, entry: u64, max_len: u64) -> u64 {
        if entry >= self.img.len() as u64 {
            return 0;
        }
        if let Some((b, e)) = self.function_range(entry) {
            if b == entry {
                return e - b;
            }
        }
        let mut e = (entry + 0x10) & !0xFu64;
        let limit = entry.saturating_add(max_len);
        while e < limit {
            let i = e as usize;
            if i >= self.img.len() || i < 2 {
                break;
            }
            if self.img[i - 1] == 0xCC && self.img[i - 2] == 0xCC && self.img[i] != 0xCC {
                return e - entry;
            }
            e += 0x10;
        }
        0
    }

    fn find_next_call(&self, start: u64, max_scan: u64) -> u64 {
        let mut cur = start;
        let stop = start.saturating_add(max_scan);
        while cur < stop {
            match decode_at(&self.img, cur) {
                None => {
                    cur += 1;
                }
                Some(ins) => {
                    if ins.mnemonic() == Mnemonic::Call {
                        return cur;
                    }
                    let len = ins.len();
                    cur += if len > 0 { len as u64 } else { 1 };
                }
            }
        }
        0
    }

    fn call_target(&self, va: u64) -> u64 {
        call_target(&self.img, va)
    }

    fn find_string_rvas(&self, text: &str) -> Vec<u64> {
        if let Some(v) = self.str_cache.get(text) {
            return v.clone();
        }
        let mut out = Vec::new();
        if self.rdata.is_empty() || text.is_empty() {
            return out;
        }
        let t = text.as_bytes();
        let n = t.len();
        if n + 1 > self.rdata.len() {
            return out;
        }
        for i in 0..=(self.rdata.len() - n - 1) {
            if self.rdata[i] != t[0] {
                continue;
            }
            if &self.rdata[i..i + n] == t && self.rdata[i + n] == 0 {
                out.push(self.rdata_rva + i as u64);
                if out.len() >= 16 {
                    break;
                }
            }
        }
        out
    }

    fn find_string_rvas_fuzzy(&self, text: &str) -> Vec<u64> {
        let mut out = Vec::new();
        if self.rdata.is_empty() || text.len() < 12 {
            return out;
        }
        let nq = norm_alnum(text.as_bytes());
        if nq.len() < 10 {
            return out;
        }
        let mut qgrams: Vec<u32> = nq.windows(3).map(|w| ((w[0] as u32) << 16) | ((w[1] as u32) << 8) | w[2] as u32).collect();
        qgrams.sort_unstable();
        qgrams.dedup();
        let min_len = (nq.len() * 55 / 100).max(6);
        let max_len = (nq.len() * 165 / 100).max(nq.len() + 12);
        let data = &self.rdata;
        let mut best = 0f32;
        let mut second = 0f32;
        let mut best_raw: Vec<u8> = Vec::new();
        let mut pos = 0usize;
        while pos < data.len() {
            while pos < data.len() && (data[pos] < 0x20 || data[pos] > 0x7e) {
                pos += 1;
            }
            let st = pos;
            while pos < data.len() && data[pos] >= 0x20 && data[pos] <= 0x7e {
                pos += 1;
            }
            if pos <= st || pos >= data.len() || data[pos] != 0 {
                continue;
            }
            let raw = &data[st..pos];
            if raw.len() < min_len || raw.len() > max_len {
                continue;
            }
            let nc = norm_alnum(raw);
            if nc.len() < min_len || nc.len() > max_len {
                continue;
            }
            let mut shared = 0usize;
            if nc.len() >= 3 {
                for w in nc.windows(3) {
                    let g = ((w[0] as u32) << 16) | ((w[1] as u32) << 8) | w[2] as u32;
                    if qgrams.binary_search(&g).is_ok() {
                        shared += 1;
                    }
                }
            }
            if shared < 2 && shared * 5 < qgrams.len() {
                continue;
            }
            let r = lev_ratio(&nq, &nc);
            if r > best + 1e-5 {
                second = best;
                best = r;
                best_raw.clear();
                best_raw.extend_from_slice(raw);
            } else if r < best - 1e-5 && r > second {
                second = r;
            }
        }
        if best < 0.82 || (second > 0.0 && best - second < 0.03 && best < 0.97) {
            return out;
        }
        if best_raw.is_empty() {
            return out;
        }
        for p in memchr::memmem::find_iter(data, &best_raw) {
            if p > 0 {
                let prev = data[p - 1];
                if prev >= 0x20 && prev <= 0x7e {
                    continue;
                }
            }
            let end = p + best_raw.len();
            if end < data.len() && data[end] == 0 {
                out.push(self.rdata_rva + p as u64);
                if out.len() >= 16 {
                    break;
                }
            }
        }
        out
    }

    fn prime_string_rvas(&mut self, texts: &[String], progress: &mut Progress) {
        if self.rdata.is_empty() || texts.is_empty() {
            return;
        }
        let size = self.rdata.len();
        let np = texts.len();
        let mut next: Vec<[i32; 256]> = Vec::new();
        next.push([-1i32; 256]);
        let mut fail: Vec<i32> = vec![0];
        let mut term: Vec<i32> = vec![-1];
        let mut term_next: Vec<i32> = vec![-1; np];
        let mut lens: Vec<usize> = vec![0; np];
        let mut remaining = 0usize;

        for (i, t) in texts.iter().enumerate() {
            if t.is_empty() {
                continue;
            }
            remaining += 1;
            lens[i] = t.len();
            let mut v = 0i32;
            for &c in t.as_bytes() {
                let ci = c as usize;
                let mut u = next[v as usize][ci];
                if u < 0 {
                    u = next.len() as i32;
                    next[v as usize][ci] = u;
                    next.push([-1i32; 256]);
                    fail.push(0);
                    term.push(-1);
                }
                v = u;
            }
            term_next[i] = term[v as usize];
            term[v as usize] = i as i32;
        }
        if remaining == 0 {
            return;
        }

        let mut order: Vec<i32> = Vec::with_capacity(next.len());
        for c in 0..256 {
            let u = next[0][c];
            if u < 0 {
                next[0][c] = 0;
            } else {
                fail[u as usize] = 0;
                order.push(u);
            }
        }
        let mut oi = 0usize;
        while oi < order.len() {
            let v = order[oi] as usize;
            for c in 0..256 {
                let u = next[v][c];
                if u < 0 {
                    next[v][c] = next[fail[v] as usize][c];
                } else {
                    fail[u as usize] = next[fail[v] as usize][c];
                    order.push(u);
                }
            }
            oi += 1;
        }

        let mut res: Vec<Vec<u64>> = vec![Vec::new(); np];
        let mut done = vec![false; np];
        let data = &self.rdata;
        let mut state = 0i32;
        let mut i = 0usize;
        while i < size && remaining > 0 {
            if (i & 0x1FFFF) == 0 {
                progress.tick(i as u64, &format!("pending: {}", remaining));
            }
            state = next[state as usize][data[i] as usize];
            let mut t = term[state as usize];
            while t >= 0 {
                let ti = t as usize;
                if !done[ti] {
                    let len = lens[ti];
                    if len <= i + 1 {
                        let start = i + 1 - len;
                        if !(start + len < size && data[start + len] != 0) {
                            res[ti].push(self.rdata_rva + start as u64);
                            if res[ti].len() >= 16 {
                                done[ti] = true;
                                remaining -= 1;
                            }
                        }
                    }
                }
                t = term_next[ti];
            }
            i += 1;
        }
        for (i, t) in texts.iter().enumerate() {
            if !t.is_empty() {
                self.str_cache.insert(t.clone(), res[i].clone());
            }
        }
        progress.finish(size as u64, &format!("texts: {}", texts.len()));
    }

    fn build_data_refs(&mut self, data_lo: u64, data_hi: u64, progress: &mut Progress) {
        self.data_refs.clear();
        let img = &self.img;
        let from = self.code_lo as usize;
        let to = (self.code_hi as usize).min(img.len());
        if to < 4 {
            return;
        }
        let total = (to - from) as u64;
        let mut refs: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut i = from;
        while i + 4 <= to {
            if (i & 0x1FFFF) == 0 {
                progress.tick((i - from) as u64, &format!("targets: {}", refs.len()));
            }
            let disp = i32::from_le_bytes([img[i], img[i + 1], img[i + 2], img[i + 3]]);
            let target = (i as i64 + 4 + disp as i64) as u64;
            if target >= data_lo && target < data_hi {
                let mut back = 3usize;
                while back <= 10 && back <= i {
                    let cand = (i - back) as u64;
                    if let Some(ins) = decode_at(img, cand) {
                        if cand as usize + ins.len() != i + 4 {
                            back += 1;
                            continue;
                        }
                        let rip = get_displacement(&ins)
                            .map(|(_, b)| b == Register::RIP)
                            .unwrap_or(false);
                        if rip {
                            refs.entry(target).or_default().push(cand);
                        }
                        break;
                    }
                    back += 1;
                }
            }
            i += 1;
        }
        self.data_refs = refs;
        progress.finish(
            total,
            &format!("targets: {}", self.data_refs.len()),
        );
    }

    fn build_anchored(&mut self, rdata_lo: u64, rdata_hi: u64, progress: &mut Progress) {
        self.anchored.clear();
        let img = &self.img;
        let from = self.code_lo as usize;
        let to = (self.code_hi as usize).min(img.len());
        if to < 8 {
            return;
        }
        let total = (to - from) as u64;
        let mut anchored: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut i = from;
        while i + 4 <= to {
            if (i & 0x1FFFF) == 0 {
                progress.tick((i - from) as u64, &format!("strings: {}", anchored.len()));
            }
            let disp = i32::from_le_bytes([img[i], img[i + 1], img[i + 2], img[i + 3]]);
            let anchor_rva = (i as i64 + 4 + disp as i64) as u64;
            if anchor_rva < rdata_lo || anchor_rva >= rdata_hi {
                i += 1;
                continue;
            }
            let mut insn = 0u64;
            let mut back = 3usize;
            while back <= 10 && back <= i {
                let cand = (i - back) as u64;
                if let Some(ins) = decode_at(img, cand) {
                    if cand as usize + ins.len() == i + 4 {
                        let rip = get_displacement(&ins)
                            .map(|(_, b)| b == Register::RIP)
                            .unwrap_or(false);
                        if rip {
                            insn = cand;
                            break;
                        }
                    }
                }
                back += 1;
            }
            if insn != 0 {
                let mut cur = insn + instruction_length(img, insn) as u64;
                for _ in 0..12 {
                    let len = instruction_length(img, cur) as u64;
                    if len == 0 {
                        break;
                    }
                    if let Some(imm) = get_data(img, cur) {
                        if imm != 0 {
                            let minus = (anchor_rva as i64 - imm) as u64;
                            if minus >= rdata_lo && minus < rdata_hi {
                                anchored.entry(minus).or_default().push(insn);
                            }
                            let plus = (anchor_rva as i64 + imm) as u64;
                            if plus >= rdata_lo && plus < rdata_hi {
                                anchored.entry(plus).or_default().push(insn);
                            }
                        }
                    }
                    cur += len;
                }
            }
            i += 1;
        }
        self.anchored = anchored;
        progress.finish(
            total,
            &format!("strings: {}", self.anchored.len()),
        );
    }
}

fn sig_row_for(qual: &str) -> Option<&'static SigRow> {
    K_SIG_ROWS.iter().find(|r| r.qual == qual)
}

fn disambiguate_seed(d: &Dumper, qual: &str, hits: &BTreeSet<u64>) -> Option<u64> {
    if hits.len() <= 1 {
        return hits.iter().next().copied();
    }
    let row = sig_row_for(qual)?;
    if row.kind != 0 && row.kind != 4 {
        return None;
    }
    let off = row.off as usize;
    let len = row.len as usize;
    if off + len > K_SIG_BYTES.len() {
        return None;
    }
    let pat = &K_SIG_BYTES[off..off + len];
    let mut scored: Vec<(i32, i32, u64)> = hits
        .iter()
        .map(|&h| {
            let (sim, full) = prologue_similarity(&d.img, h, pat);
            let entry = if d.is_pdata_start(h) { 2 } else if d.is_function_entry(h) { 1 } else { 0 };
            (sim * 4 + entry * 3, full, h)
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
    if scored.len() >= 2 {
        let best = scored[0].0;
        let second = scored[1].0;
        if best >= 16 && best - second >= (best / 5).max(8) {
            return Some(scored[0].2);
        }
    }
    None
}

fn resolve_offsets_qual(d: &Dumper, rows: &[(&str, Mode, Option<&str>)]) -> Vec<Resolved> {
    let mut out = Vec::with_capacity(rows.len());
    for &(text, mode, qual) in rows {
        let mut r = Resolved::default();
        let mut str_rvas = d.find_string_rvas(text);
        if str_rvas.is_empty() {
            str_rvas = d.find_string_rvas_fuzzy(text);
        }
        if str_rvas.is_empty() {
            out.push(r);
            continue;
        }
        let mut refs: Vec<u64> = Vec::new();
        for &cand in &str_rvas {
            if let Some(got) = d.data_refs.get(&cand) {
                if !got.is_empty() {
                    refs = got.clone();
                    break;
                }
            }
        }
        if refs.is_empty() {
            for &cand in &str_rvas {
                if let Some(got) = d.anchored.get(&cand) {
                    if !got.is_empty() {
                        refs = got.clone();
                        break;
                    }
                }
            }
        }
        r.refs = refs.len() as i32;
        if refs.is_empty() {
            out.push(r);
            continue;
        }

        let mut encl: BTreeSet<u64> = BTreeSet::new();
        let mut callee: BTreeSet<u64> = BTreeSet::new();
        let mut biggest = 0u64;
        let mut biggest_size = 0u64;

        for &rf in &refs {
            let e = d.function_start(rf, 0x3000);
            if e != 0 {
                encl.insert(e);
                if mode == Mode::Largest {
                    let sz = d.function_size(e, 0x60000);
                    if sz > biggest_size {
                        biggest_size = sz;
                        biggest = e;
                    }
                }
            }
            let site = d.find_next_call(rf, 0x80);
            if site != 0 {
                let c = d.call_target(site);
                if c != 0 {
                    callee.insert(c);
                }
            }
        }

        if mode == Mode::Largest && biggest != 0 {
            r.rva = biggest;
            r.distinct = 1;
            out.push(r);
            continue;
        }
        let hits = if mode == Mode::CallAfter {
            &callee
        } else {
            &encl
        };
        r.distinct = hits.len() as i32;
        if let Some(&first) = hits.iter().next() {
            r.rva = first;
        }
        if hits.len() > 1 {
            if let Some(q) = qual {
                if let Some(chosen) = disambiguate_seed(d, q, hits) {
                    r.rva = chosen;
                    r.distinct = 1;
                }
            }
        }
        out.push(r);
    }
    out
}

fn resolve_offsets(d: &Dumper, rows: &[(&str, Mode)]) -> Vec<Resolved> {
    let tmp: Vec<(&str, Mode, Option<&str>)> = rows.iter().map(|&(t, m)| (t, m, None)).collect();
    resolve_offsets_qual(d, &tmp)
}

fn nth_site(d: &Dumper, fn_rva: u64, kind: ChainKind, want: u32) -> Option<u64> {
    let (b, e) = match d.function_range(fn_rva) {
        Some(x) => x,
        None => {
            let b = fn_rva;
            let e = fn_rva + d.function_size(fn_rva, 0x60000);
            (b, e)
        }
    };
    if e <= b {
        return None;
    }
    let mut idx = 0u32;
    let mut cur = b;
    while cur < e {
        let ins = match decode_at(&d.img, cur) {
            Some(i) => i,
            None => {
                cur += 1;
                continue;
            }
        };
        match kind {
            ChainKind::Call => {
                if ins.mnemonic() == Mnemonic::Call {
                    let t = d.call_target(cur);
                    if t != 0 {
                        if idx == want {
                            return Some(t);
                        }
                        idx += 1;
                    }
                }
            }
            ChainKind::Ref => {
                let mut has = false;
                let mut tgt = 0u64;
                for k in 0..ins.op_count() {
                    if ins.op_kind(k) == OpKind::Memory && ins.memory_base() == Register::RIP {
                        has = true;
                        tgt = ins.memory_displacement64();
                        break;
                    }
                }
                if has {
                    if idx == want {
                        return Some(tgt);
                    }
                    idx += 1;
                }
            }
        }
        let len = ins.len();
        cur += if len > 0 { len as u64 } else { 1 };
    }
    None
}

fn walk_path(d: &Dumper, fn_rva: u64, r: &ChainRow) -> u64 {
    let mut cur = fn_rva;
    for i in 0..r.count as usize {
        let s = &K_CHAIN_STEPS[r.first as usize + i];
        match nth_site(d, cur, s.kind, s.k) {
            Some(next) if next != 0 => cur = next,
            _ => return 0,
        }
    }
    cur
}

fn collect_relations(d: &Dumper, fn_rva: u64) -> (Vec<u64>, Vec<u64>) {
    let (b, e) = match d.function_range(fn_rva) {
        Some(x) => x,
        None => {
            let sz = d.function_size(fn_rva, 0x60000);
            if sz == 0 {
                return (Vec::new(), Vec::new());
            }
            (fn_rva, fn_rva + sz)
        }
    };
    if e <= b || b as usize >= d.img.len() {
        return (Vec::new(), Vec::new());
    }
    let mut calls = Vec::new();
    let mut refs = Vec::new();
    let mut cur = b;
    let end = e.min(d.img.len() as u64);
    while cur < end {
        let ins = match decode_at(&d.img, cur) {
            Some(i) => i,
            None => {
                cur += 1;
                continue;
            }
        };
        if ins.mnemonic() == Mnemonic::Call {
            let t = d.call_target(cur);
            if t != 0 {
                calls.push(t);
            }
        }
        for k in 0..ins.op_count() {
            if ins.op_kind(k) == OpKind::Memory && ins.memory_base() == Register::RIP {
                refs.push(ins.memory_displacement64());
                break;
            }
        }
        let len = ins.len();
        cur += if len > 0 { len as u64 } else { 1 };
    }
    (calls, refs)
}

fn qual_namespace(qual: &str) -> (&str, &str) {
    match qual.rsplit_once("::") {
        Some((ns, id)) => (ns, id),
        None => ("", qual),
    }
}

fn family_cue(
    qual: &str,
    target: u64,
    names: &[String],
    slots: &[Slot],
    data_target: bool,
) -> i32 {
    if !data_target {
        return 0;
    }
    let (ns, id) = qual_namespace(qual);
    let idb = id.as_bytes();
    let mut score = 0i32;
    let mut hits = 0i32;
    for (i, nm) in names.iter().enumerate() {
        if nm == qual || slots[i].rva == 0 {
            continue;
        }
        let (ns2, id2) = qual_namespace(nm);
        if ns2 != ns {
            continue;
        }
        let id2b = id2.as_bytes();
        let common = idb
            .iter()
            .zip(id2b.iter())
            .take_while(|(a, b)| a == b)
            .count();
        if common < 4 {
            continue;
        }
        let dist = target.abs_diff(slots[i].rva);
        if dist <= 0x800 {
            hits += 1;
            score += (28 - (dist / 32).min(24) as i32).max(4);
        }
    }
    if hits > 1 {
        score += 8;
    }
    score.min(80)
}

fn qual_prologue_cue(d: &Dumper, qual: &str, target: u64) -> i32 {
    let mut best = 0i32;
    let t = target as usize;
    if t >= d.img.len() {
        return 0;
    }
    for row in K_SIG_ROWS {
        if row.qual != qual || row.kind != 0 || row.len == 0 {
            continue;
        }
        let off = row.off as usize;
        let len = row.len as usize;
        if off + len > K_SIG_BYTES.len() {
            continue;
        }
        let (score, full, max_score, npat) =
            prologue_stats(&d.img, target, &K_SIG_BYTES[off..off + len]);
        if max_score <= 0 || npat < 2 {
            continue;
        }
        if full >= 2 && score * 100 >= max_score * 80 {
            best = best.max(48);
        } else if score * 100 >= max_score * 62 {
            best = best.max(18);
        }
    }
    best
}

#[derive(Clone)]
struct ChainCand {
    node: u64,
    score: i32,
    cost: i32,
}

fn graph_cue(
    d: &Dumper,
    qual: &str,
    kind: ChainKind,
    target: u64,
    names: &[String],
    slots: &[Slot],
) -> i32 {
    let mut sc = 0i32;
    match kind {
        ChainKind::Call => {
            if d.is_function_entry(target) {
                sc += 12;
            } else if target >= d.code_lo && target < d.code_hi {
                sc += 3;
            } else {
                return -1000;
            }
            sc += qual_prologue_cue(d, qual, target);
        }
        ChainKind::Ref => {
            let in_code = target >= d.code_lo && target < d.code_hi;
            if !in_code && target as usize > 0 && target as usize <= d.img.len() {
                sc += 6;
            }
            sc += family_cue(qual, target, names, slots, !in_code);
        }
    }
    for (i, nm) in names.iter().enumerate() {
        if nm != qual && slots[i].rva == target {
            sc += 10;
            break;
        }
    }
    sc
}

fn walk_chain_graph(
    d: &Dumper,
    anchor: u64,
    r: &ChainRow,
    names: &[String],
    slots: &[Slot],
) -> u64 {
    if r.count == 0 || anchor == 0 {
        return 0;
    }
    let steps = &K_CHAIN_STEPS[r.first as usize..r.first as usize + r.count as usize];
    let mut beam: Vec<ChainCand> = vec![ChainCand {
        node: anchor,
        score: 0,
        cost: 0,
    }];
    for (si, s) in steps.iter().enumerate() {
        let mut next: Vec<ChainCand> = Vec::new();
        let last = si + 1 == steps.len();
        for cand in &beam {
            let (calls, refs) = collect_relations(d, cand.node);
            let edges = match s.kind {
                ChainKind::Call => &calls,
                ChainKind::Ref => &refs,
            };
            for (idx, &tgt) in edges.iter().enumerate() {
                if tgt == 0 || tgt as usize >= d.img.len() {
                    continue;
                }
                if s.kind == ChainKind::Call && (tgt < d.code_lo || tgt >= d.code_hi) {
                    continue;
                }
                let delta = (idx as i32 - s.k as i32).abs();
                let mut score = cand.score - delta.min(120) * 4;
                let cost = cand.cost + delta.min(120);
                if s.kind == ChainKind::Call {
                    if d.is_function_entry(tgt) {
                        score += 8;
                    } else if tgt >= d.code_lo && tgt < d.code_hi {
                        score += 1;
                    }
                } else if tgt < d.code_lo || tgt >= d.code_hi {
                    score += 3;
                }
                if last {
                    score += graph_cue(d, r.qual, s.kind, tgt, names, slots);
                }
                next.push(ChainCand {
                    node: tgt,
                    score,
                    cost,
                });
            }
        }
        if next.is_empty() {
            return 0;
        }
        next.sort_by(|a, b| b.score.cmp(&a.score).then(a.cost.cmp(&b.cost)));
        next.dedup_by(|a, b| a.node == b.node);
        if next.len() > 96 {
            next.truncate(96);
        }
        beam = next;
    }
    if beam.is_empty() {
        return 0;
    }
    let best = &beam[0];
    if beam.len() >= 2 {
        let margin = best.score - beam[1].score;
        if best.score < 16 || (margin < 5 && best.score < 30) {
            return 0;
        }
    } else if best.score < 16 {
        return 0;
    }
    best.node
}

struct MultiPat {
    next: Vec<[i32; 256]>,
    fail: Vec<i32>,
    term: Vec<i32>,
    term_next: Vec<i32>,
    len: Vec<usize>,
    first: Vec<i64>,
}

impl MultiPat {
    fn with_capacity(total_len: usize, npat: usize) -> Self {
        let mut next = Vec::with_capacity(total_len + 1);
        next.push([-1i32; 256]);
        let mut fail = Vec::with_capacity(total_len + 1);
        fail.push(0);
        let mut term = Vec::with_capacity(total_len + 1);
        term.push(-1);
        MultiPat {
            next,
            fail,
            term,
            term_next: vec![-1; npat],
            len: vec![0; npat],
            first: vec![-1; npat],
        }
    }

    fn add(&mut self, id: usize, p: &[u8]) {
        self.len[id] = p.len();
        if p.is_empty() {
            return;
        }
        let mut v = 0i32;
        for &c in p {
            let ci = c as usize;
            let mut u = self.next[v as usize][ci];
            if u < 0 {
                u = self.next.len() as i32;
                self.next[v as usize][ci] = u;
                self.next.push([-1i32; 256]);
                self.fail.push(0);
                self.term.push(-1);
            }
            v = u;
        }
        self.term_next[id] = self.term[v as usize];
        self.term[v as usize] = id as i32;
    }

    fn build(&mut self) {
        let mut order: Vec<i32> = Vec::with_capacity(self.next.len());
        for c in 0..256 {
            let u = self.next[0][c];
            if u < 0 {
                self.next[0][c] = 0;
            } else {
                self.fail[u as usize] = 0;
                order.push(u);
            }
        }
        let mut oi = 0usize;
        while oi < order.len() {
            let v = order[oi] as usize;
            for c in 0..256 {
                let u = self.next[v][c];
                if u < 0 {
                    self.next[v][c] = self.next[self.fail[v] as usize][c];
                } else {
                    self.fail[u as usize] = self.next[self.fail[v] as usize][c];
                    order.push(u);
                }
            }
            oi += 1;
        }
    }

    fn scan(&mut self, img: &[u8], progress: &mut Progress) {
        let total = img.len() as u64;
        let mut remaining = self.len.iter().filter(|&&l| l > 0).count();
        let mut state = 0i32;
        for (i, &b) in img.iter().enumerate() {
            if remaining == 0 {
                break;
            }
            if (i & 0x3FFFF) == 0 {
                progress.tick(i as u64, &format!("found: {}", self.first.len() - remaining));
            }
            state = self.next[state as usize][b as usize];
            let mut t = self.term[state as usize];
            while t >= 0 {
                let ti = t as usize;
                if self.first[ti] < 0 && i + 1 >= self.len[ti] {
                    self.first[ti] = (i + 1 - self.len[ti]) as i64;
                    remaining -= 1;
                }
                t = self.term_next[ti];
            }
        }
        progress.finish(total, &format!("found: {}", self.first.len() - remaining));
    }
}

fn validate_sorted_table(
    img: &[u8],
    start: usize,
    count: usize,
    func_table: &[(u64, u64)],
) -> usize {
    let mut hits = 0usize;
    for j in 0..count {
        let off = start + j * 5;
        if off + 4 > img.len() {
            break;
        }
        let v = u32::from_le_bytes([img[off], img[off + 1], img[off + 2], img[off + 3]]) as u64;
        if func_table.binary_search_by_key(&v, |x| x.0).is_ok() {
            hits += 1;
            continue;
        }
        let i = v as usize;
        if v & 0xF == 0
            && i >= 2
            && i < img.len()
            && img[i] != 0xCC
            && img[i - 1] == 0xCC
            && img[i - 2] == 0xCC
        {
            hits += 1;
        }
    }
    hits
}

fn find_sorted_table(
    img: &[u8],
    rdata_lo: u64,
    rdata_hi: u64,
    code_lo: u64,
    code_hi: u64,
    func_table: &[(u64, u64)],
) -> Option<(u64, usize)> {
    let lo = rdata_lo as usize;
    let hi = (rdata_hi as usize).min(img.len());
    if hi <= lo {
        return None;
    }
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    for r in 0..5usize {
        let mut off = lo + r;
        let mut cur_start = 0usize;
        let mut cur_len = 0usize;
        let mut prev = 0u32;
        while off + 4 <= hi {
            let v = u32::from_le_bytes([img[off], img[off + 1], img[off + 2], img[off + 3]]);
            let valid = v as u64 >= code_lo && (v as u64) < code_hi;
            if valid && cur_len > 0 && v > prev {
                cur_len += 1;
                prev = v;
            } else {
                if cur_len >= 1000 && cur_len > best_len {
                    let hits = validate_sorted_table(img, cur_start, cur_len, func_table);
                    if hits * 100 >= cur_len * 80 {
                        best_len = cur_len;
                        best_start = cur_start;
                    }
                }
                if valid {
                    cur_start = off;
                    cur_len = 1;
                    prev = v;
                } else {
                    cur_len = 0;
                }
            }
            off += 5;
        }
        if cur_len >= 1000 && cur_len > best_len {
            let hits = validate_sorted_table(img, cur_start, cur_len, func_table);
            if hits * 100 >= cur_len * 80 {
                best_len = cur_len;
                best_start = cur_start;
            }
        }
    }
    if best_len >= 1000 {
        Some((best_start as u64, best_len))
    } else {
        None
    }
}

struct MaskScan {
    r_val: Vec<Option<u64>>,
    r_hit: Vec<u16>,
    r_conf: Vec<bool>,
    l_val: Vec<Option<u64>>,
    l_hit: Vec<u16>,
    l_conf: Vec<bool>,
}

fn scan_masked(d: &Dumper, progress: &mut Progress) -> MaskScan {
    let img = &d.img;
    let nr = K_SIG_ROWS.len();
    let nl = K_LAY_SIG_ROWS.len();
    let n = nr + nl;
    let mut next: Vec<[i32; 256]> = Vec::new();
    next.push([-1i32; 256]);
    let mut fail: Vec<i32> = vec![0];
    let mut term: Vec<i32> = vec![-1];
    let mut term_next: Vec<i32> = vec![-1; n];
    let mut aoff = vec![0usize; n];
    let mut alen = vec![0usize; n];
    for id in 0..n {
        let row = if id < nr { &K_SIG_ROWS[id] } else { &K_LAY_SIG_ROWS[id - nr] };
        let ao = row.anchor_off as usize;
        let al = row.anchor_len as usize;
        aoff[id] = ao;
        alen[id] = al;
        let anchor = &K_SIG_BYTES[row.off as usize + ao..row.off as usize + ao + al];
        let mut v = 0i32;
        for &c in anchor {
            let ci = c as usize;
            let mut u = next[v as usize][ci];
            if u < 0 {
                u = next.len() as i32;
                next[v as usize][ci] = u;
                next.push([-1i32; 256]);
                fail.push(0);
                term.push(-1);
            }
            v = u;
        }
        term_next[id] = term[v as usize];
        term[v as usize] = id as i32;
    }
    let mut order: Vec<i32> = Vec::new();
    for c in 0..256 {
        let u = next[0][c];
        if u < 0 {
            next[0][c] = 0;
        } else {
            fail[u as usize] = 0;
            order.push(u);
        }
    }
    let mut oi = 0usize;
    while oi < order.len() {
        let v = order[oi] as usize;
        for c in 0..256 {
            let u = next[v][c];
            if u < 0 {
                next[v][c] = next[fail[v] as usize][c];
            } else {
                fail[u as usize] = next[fail[v] as usize][c];
                order.push(u);
            }
        }
        oi += 1;
    }

    let mut r_val: Vec<Option<u64>> = vec![None; nr];
    let mut r_hit = vec![0u16; nr];
    let mut r_conf = vec![false; nr];
    let mut l_val: Vec<Option<u64>> = vec![None; nl];
    let mut l_hit = vec![0u16; nl];
    let mut l_conf = vec![false; nl];
    let mut state = 0i32;
    for (i, &b) in img.iter().enumerate() {
        if (i & 0x3FFFF) == 0 {
            let done = r_hit.iter().filter(|&&h| h > 0).count() + l_hit.iter().filter(|&&h| h > 0).count();
            progress.tick(i as u64, &format!("matched: {}/{}", done, n));
        }
        state = next[state as usize][b as usize];
        let mut t = term[state as usize];
        while t >= 0 {
            let ti = t as usize;
            let is_r = ti < nr;
            let idx = if is_r { ti } else { ti - nr };
            let row = if is_r { &K_SIG_ROWS[idx] } else { &K_LAY_SIG_ROWS[idx] };
            let al = alen[ti];
            let ao = aoff[ti];
            let end = i + 1;
            if end >= al {
                let apos = end - al;
                if apos >= ao {
                    let cand = apos - ao;
                    let off = row.off as usize;
                    let len = row.len as usize;
                    let ce = cand + len;
                    if ce <= img.len() {
                        let mut ok = true;
                        let seg = &img[cand..ce];
                        let bytes = &K_SIG_BYTES[off..off + len];
                        let mask = &K_SIG_MASK[off..off + len];
                        for j in 0..len {
                            if mask[j] == 1 && seg[j] != bytes[j] {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            let val = eval_sig(d, cand, row);
                            let (vals, hits, conf) = if is_r {
                                (&mut r_val, &mut r_hit, &mut r_conf)
                            } else {
                                (&mut l_val, &mut l_hit, &mut l_conf)
                            };
                            if !conf[idx] {
                                if hits[idx] == 0 {
                                    vals[idx] = val;
                                } else if vals[idx] != val {
                                    conf[idx] = true;
                                    vals[idx] = None;
                                }
                            }
                            hits[idx] = hits[idx].saturating_add(1);
                        }
                    }
                }
            }
            t = term_next[ti];
        }
    }
    let done = r_val
        .iter()
        .zip(r_conf.iter())
        .filter(|(v, c)| v.is_some() && !**c)
        .count()
        + l_val
            .iter()
            .zip(l_conf.iter())
            .filter(|(v, c)| v.is_some() && !**c)
            .count();
    progress.finish(img.len() as u64, &format!("resolved: {}/{}", done, n));
    MaskScan { r_val, r_hit, r_conf, l_val, l_hit, l_conf }
}

fn eval_sig(d: &Dumper, cand: usize, row: &SigRow) -> Option<u64> {
    let img = &d.img;
    let eff = cand as i64 + row.delta as i64;
    if eff < 0 {
        return None;
    }
    let addr = eff as u64;
    if addr as usize >= img.len() {
        return None;
    }
    match row.kind {
        0 => Some(addr),
        1 => {
            let ins = decode_at(img, addr)?;
            for k in 0..ins.op_count() {
                if ins.op_kind(k) == OpKind::Memory && ins.memory_base() == Register::RIP {
                    let t = (ins.memory_displacement64() as i64) + row.bias as i64;
                    if t >= 0 && (t as u64) < img.len() as u64 {
                        return Some(t as u64);
                    }
                }
            }
            None
        }
        2 => {
            let ins = decode_at(img, addr)?;
            for k in 0..ins.op_count() {
                if ins.op_kind(k) == OpKind::Memory && ins.memory_base() != Register::RIP {
                    return Some(ins.memory_displacement64());
                }
            }
            None
        }
        3 => {
            let ins = decode_at(img, addr)?;
            for k in 0..ins.op_count() {
                if let Ok(v) = ins.try_immediate(k) {
                    return Some(v);
                }
            }
            None
        }
        4 => match d.function_range(addr) {
            Some((b, _)) if b != 0 => Some(b),
            _ => None,
        },
        _ => None,
    }
}

fn find_rtti_locator(img: &[u8], name: &[u8]) -> Option<u64> {
    for name_pos in memchr::memmem::find_iter(img, name) {
        if name_pos < 16 {
            continue;
        }
        let td_rva = (name_pos - 16) as u32;
        let pat = td_rva.to_le_bytes();
        for pos in memchr::memmem::find_iter(img, &pat) {
            if pos < 12 || pos + 12 > img.len() {
                continue;
            }
            let loc = pos - 12;
            if loc + 24 > img.len() {
                continue;
            }
            if rd32(img, loc) == 1
                && rd32(img, loc + 4) == 0
                && rd32(img, loc + 8) == 0
                && rd32(img, loc + 20) as usize == loc
            {
                return Some(loc as u64);
            }
        }
    }
    None
}

fn rd16(b: &[u8], off: usize) -> u16 {
    if off + 2 <= b.len() {
        u16::from_le_bytes([b[off], b[off + 1]])
    } else {
        0
    }
}
fn rd32(b: &[u8], off: usize) -> u32 {
    if off + 4 <= b.len() {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    } else {
        0
    }
}

fn rd64(b: &[u8], off: usize) -> u64 {
    if off + 8 <= b.len() {
        u64::from_le_bytes([
            b[off],
            b[off + 1],
            b[off + 2],
            b[off + 3],
            b[off + 4],
            b[off + 5],
            b[off + 6],
            b[off + 7],
        ])
    } else {
        0
    }
}

fn pe_image_base(b: &[u8]) -> u64 {
    if rd16(b, 0) == 0x5A4D {
        let pe_off = rd32(b, 0x3C) as usize;
        if pe_off + 24 + 32 <= b.len() && rd32(b, pe_off) == 0x0000_4550 {
            return rd64(b, pe_off + 24 + 24);
        }
    }
    0x1_4000_0000
}

fn valid_flag_name(s: &[u8]) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    let c0 = s[0];
    if !(c0.is_ascii_alphabetic() || c0 == b'_') {
        return false;
    }
    s[1..]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

fn read_cstr(b: &[u8], off: usize, max: usize) -> Option<String> {
    if off >= b.len() {
        return None;
    }
    let end = (off + max).min(b.len());
    let len = b[off..end].iter().position(|&c| c == 0)?;
    let s = &b[off..off + len];
    if s.is_empty() || !s.iter().all(|&c| c >= 0x20 && c <= 0x7e) {
        return None;
    }
    std::str::from_utf8(s).ok().map(|x| x.to_string())
}

fn parse_imports(img: &[u8]) -> HashMap<u64, String> {
    let mut out: HashMap<u64, String> = HashMap::new();
    if img.len() < 0x40 || rd16(img, 0) != 0x5A4D {
        return out;
    }
    let pe = rd32(img, 0x3C) as usize;
    if pe + 24 > img.len() || rd32(img, pe) != 0x0000_4550 {
        return out;
    }
    let opt = pe + 24;
    let magic = rd16(img, opt);
    let dd = if magic == 0x20b { opt + 112 } else { opt + 96 };
    if dd + 16 > img.len() {
        return out;
    }
    let imp_rva = rd32(img, dd + 8) as usize;
    let imp_sz = rd32(img, dd + 12) as usize;
    if imp_rva == 0 || imp_rva >= img.len() {
        return out;
    }
    let max_desc = (imp_sz / 20).clamp(1, 4096);
    let mut p = imp_rva;
    for _ in 0..max_desc {
        if p + 20 > img.len() {
            break;
        }
        let oft = rd32(img, p) as usize;
        let name_rva = rd32(img, p + 12) as usize;
        let ft = rd32(img, p + 16) as usize;
        if oft == 0 && name_rva == 0 && ft == 0 {
            break;
        }
        let dll = read_cstr(img, name_rva, 256).unwrap_or_default();
        let mut thunk = if oft != 0 { oft } else { ft };
        let mut slot = if ft != 0 { ft } else { oft };
        for _ in 0..8192 {
            if thunk + 8 > img.len() || slot + 8 > img.len() {
                break;
            }
            let val = rd64(img, thunk);
            if val == 0 {
                break;
            }
            if val >> 63 == 0 {
                let nr = val as usize;
                if nr + 2 < img.len() {
                    if let Some(func) = read_cstr(img, nr + 2, 512) {
                        if !dll.is_empty() {
                            out.entry(slot as u64).or_insert_with(|| format!("{}!{}", dll, func));
                        } else {
                            out.entry(slot as u64).or_insert(func);
                        }
                    }
                }
            }
            thunk += 8;
            slot += 8;
        }
        p += 20;
    }
    out
}

fn load_image(path: &Path) -> Result<Vec<u8>, String> {
    let file = fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    if file.len() >= 64 && rd16(&file, 0) == 0x5A4D {
        let pe_off = rd32(&file, 0x3C) as usize;
        if pe_off + 24 <= file.len() && rd32(&file, pe_off) == 0x0000_4550 {
            let section_count = rd16(&file, pe_off + 6) as usize;
            let optional_size = rd16(&file, pe_off + 20) as usize;
            let optional = pe_off + 24;
            let section_table = optional + optional_size;
            if section_count > 0
                && section_count <= 96
                && optional_size >= 64
                && section_table + section_count * 40 <= file.len()
            {
                let size_of_image = rd32(&file, optional + 56) as usize;
                let size_of_headers = rd32(&file, optional + 60) as usize;
                let mut raw_layout = false;
                for i in 0..section_count {
                    let e = section_table + i * 40;
                    let va = rd32(&file, e + 12) as usize;
                    let raw = rd32(&file, e + 20) as usize;
                    let raw_size = rd32(&file, e + 16) as usize;
                    if raw_size != 0 && raw != 0 && raw != va {
                        raw_layout = true;
                        break;
                    }
                }
                if raw_layout && size_of_image >= size_of_headers && size_of_image <= 0x8000_0000 {
                    let mut img = vec![0u8; size_of_image];
                    let header_bytes = size_of_headers.min(file.len()).min(img.len());
                    img[..header_bytes].copy_from_slice(&file[..header_bytes]);
                    for i in 0..section_count {
                        let e = section_table + i * 40;
                        let va = rd32(&file, e + 12) as usize;
                        let raw = rd32(&file, e + 20) as usize;
                        let raw_size = rd32(&file, e + 16) as usize;
                        if raw_size == 0
                            || raw + raw_size > file.len()
                            || va >= img.len()
                        {
                            continue;
                        }
                        let copy_size = raw_size.min(img.len() - va);
                        img[va..va + copy_size].copy_from_slice(&file[raw..raw + copy_size]);
                    }
                    return Ok(img);
                }
            }
        }
    }
    Ok(file)
}

struct Bounds {
    text_lo: u64,
    text_hi: u64,
    rdata_lo: u64,
    rdata_hi: u64,
    data_lo: u64,
    data_hi: u64,
    pdata_lo: u64,
    pdata_hi: u64,
}

fn parse_section_bounds(b: &[u8]) -> Option<Bounds> {
    if rd16(b, 0) != 0x5A4D {
        return None;
    }
    let pe_off = rd32(b, 0x3C) as usize;
    if rd32(b, pe_off) != 0x0000_4550 {
        return None;
    }
    let section_count = rd16(b, pe_off + 6) as usize;
    let optional_size = rd16(b, pe_off + 20) as usize;
    let section_table = pe_off + 24 + optional_size;
    if section_count == 0 || section_count > 96 {
        return None;
    }
    let mut out = Bounds {
        text_lo: 0,
        text_hi: 0,
        rdata_lo: 0,
        rdata_hi: 0,
        data_lo: 0,
        data_hi: 0,
        pdata_lo: 0,
        pdata_hi: 0,
    };
    for i in 0..section_count {
        let e = section_table + i * 40;
        if e + 40 > b.len() {
            break;
        }
        let mut name_bytes = [0u8; 8];
        name_bytes.copy_from_slice(&b[e..e + 8]);
        let name_len = name_bytes.iter().position(|&c| c == 0).unwrap_or(8);
        let name = &name_bytes[..name_len];
        let virtual_size = rd32(b, e + 8) as u64;
        let va = rd32(b, e + 12) as u64;
        let raw_size = rd32(b, e + 16) as u64;
        if name == b".text" {
            out.text_lo = va;
            out.text_hi = va + virtual_size;
        } else if name == b".rdata" {
            out.rdata_lo = va;
            out.rdata_hi = va + virtual_size;
        } else if name == b".data" {
            out.data_lo = va;
            out.data_hi = va + if virtual_size != 0 { virtual_size } else { raw_size };
        } else if name == b".pdata" {
            out.pdata_lo = va;
            out.pdata_hi = va + if raw_size != 0 { raw_size } else { virtual_size };
        }
    }
    if out.pdata_lo == 0 {
        let optional = pe_off + 24;
        if optional + 240 <= b.len() {
            let num_rva = rd32(b, optional + 108);
            if num_rva > 3 {
                let dir = optional + 112 + 3 * 8;
                let addr = rd32(b, dir) as u64;
                let size = rd32(b, dir + 4) as u64;
                if addr != 0 && size != 0 && size <= 0x0400_0000 {
                    out.pdata_lo = addr;
                    out.pdata_hi = addr + size;
                }
            }
        }
    }
    if out.text_lo != 0 && out.text_hi > out.text_lo {
        Some(out)
    } else {
        None
    }
}

fn build_function_table(img: &[u8], pdata_lo: u64, pdata_hi: u64, code_lo: u64, code_hi: u64) -> Vec<(u64, u64)> {
    if pdata_hi <= pdata_lo {
        return Vec::new();
    }
    let lo = pdata_lo as usize;
    let hi = (pdata_hi as usize).min(img.len());
    if hi <= lo || hi - lo < 12 {
        return Vec::new();
    }
    let size = (hi - lo) - ((hi - lo) % 12);
    let mut entries: Vec<(u64, u64)> = Vec::new();
    let mut off = 0usize;
    while off + 12 <= size {
        let p = lo + off;
        let begin = rd32(img, p) as u64;
        let end = rd32(img, p + 4) as u64;
        off += 12;
        if begin == 0 || end <= begin {
            continue;
        }
        if code_hi > code_lo && (begin < code_lo || begin >= code_hi || end > code_hi) {
            continue;
        }
        entries.push((begin, end));
    }
    entries.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(entries.len());
    for (b, e) in entries {
        if let Some(last) = merged.last_mut() {
            if last.0 == b {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((b, e));
    }
    merged
}

fn version_tag(exe_path: &Path, img: &[u8]) -> String {
    let name = exe_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let bytes = name.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() {
            let st = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i - st >= 16 {
                return name[st..i].to_string();
            }
        } else {
            i += 1;
        }
    }
    let build = hyperion::extract_client_build(img);
    if build != "0.0.0.0" {
        return build;
    }
    "unknown".to_string()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum STag {
    None,
    Base,
    Stored,
    Addr,
    PtrAddr,
    BaseMinusS,
    IdxMinusS,
    AddrMinusV,
    AddrPlusV,
    AddrXorV,
    StoredMinusBase,
    StoredMinusImm,
    StoredPlusBase,
    StoredPlusImm,
}

fn gpr_idx(r: Register) -> i32 {
    let n = r as u32;
    match n {
        1..=4 => (n - 1) as i32,
        5..=20 => (n - 5) as i32,
        21..=36 => (n - 21) as i32,
        37..=52 => (n - 37) as i32,
        53..=68 => (n - 53) as i32,
        _ => -1,
    }
}

fn tag_of(tags: &[STag; 16], r: Register) -> STag {
    let i = gpr_idx(r);
    if i >= 0 {
        tags[i as usize]
    } else {
        STag::None
    }
}

fn set_tag(tags: &mut [STag; 16], r: Register, t: STag) {
    let i = gpr_idx(r);
    if i >= 0 {
        tags[i as usize] = t;
    }
}

fn enc_operand(tags: &[STag; 16], ins: &Instruction, k: u32, d: i64) -> (u8, STag, i64) {
    let kind = ins.op_kind(k);
    if kind == OpKind::Register {
        return (0, tag_of(tags, ins.op_register(k)), 0);
    }
    if kind == OpKind::Memory {
        let base = ins.memory_base();
        let index = ins.memory_index();
        let disp = ins.memory_displacement64() as i32 as i64;
        if base == Register::RIP {
            return (1, STag::None, 0);
        }
        let bt = if base != Register::None { tag_of(tags, base) } else { STag::None };
        let it = if index != Register::None { tag_of(tags, index) } else { STag::None };
        if disp == d && (it == STag::IdxMinusS || bt == STag::IdxMinusS) {
            return (2, STag::IdxMinusS, 0);
        }
        if disp == d && base != Register::None {
            return (1, STag::Stored, 0);
        }
        if disp == 0 && matches!(bt, STag::Addr | STag::PtrAddr) && index == Register::None {
            return (1, STag::Stored, 0);
        }
        return (1, STag::None, 0);
    }
    if let Ok(v) = ins.try_immediate(k) {
        return (3, STag::None, v as i64);
    }
    (4, STag::None, 0)
}

fn enc_mark_base(tags: &mut [STag; 16], ins: &Instruction, k: u32, d: i64) {
    if ins.op_kind(k) != OpKind::Memory {
        return;
    }
    let base = ins.memory_base();
    if base == Register::None || base == Register::RIP {
        return;
    }
    let disp = ins.memory_displacement64() as i32 as i64;
    if disp == d && tag_of(tags, base) == STag::None {
        set_tag(tags, base, STag::Base);
    }
}

fn classify_enc_tracked(insns: &[Instruction], d: i64, reset_control: bool) -> Vec<(u64, u8)> {
    let mut tags = [STag::None; 16];
    let mut modes: Vec<(u64, u8)> = Vec::new();
    for ins in insns {
        let m = ins.mnemonic();
        let oc = ins.op_count();
        if reset_control
            && matches!(
                m,
                Mnemonic::Call | Mnemonic::Ret | Mnemonic::Jmp | Mnemonic::Int3
            )
        {
            tags = [STag::None; 16];
            continue;
        }
        if m == Mnemonic::Lea
            && oc == 2
            && ins.op_kind(0) == OpKind::Register
            && ins.op_kind(1) == OpKind::Memory
        {
            let dst = ins.op_register(0);
            let base = ins.memory_base();
            let index = ins.memory_index();
            let disp = ins.memory_displacement64() as i32 as i64;
            if base == Register::RIP {
                set_tag(&mut tags, dst, STag::None);
                continue;
            }
            let bi = if base != Register::None { gpr_idx(base) } else { -1 };
            let ii = if index != Register::None { gpr_idx(index) } else { -1 };
            let bt = if bi >= 0 { tags[bi as usize] } else { STag::None };
            let it = if ii >= 0 { tags[ii as usize] } else { STag::None };
            if base != Register::None && disp == d && ii < 0 {
                if bi >= 0 && tags[bi as usize] == STag::None {
                    tags[bi as usize] = STag::Base;
                }
                set_tag(&mut tags, dst, STag::Addr);
            } else if matches!(bt, STag::Addr | STag::PtrAddr)
                || matches!(it, STag::Addr | STag::PtrAddr)
            {
                set_tag(&mut tags, dst, STag::AddrPlusV);
            } else {
                set_tag(&mut tags, dst, STag::None);
            }
            continue;
        }
        if matches!(
            m,
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsxd | Mnemonic::Movsx
        ) && oc == 2
            && ins.op_kind(0) == OpKind::Register
            && ins.op_kind(1) == OpKind::Memory
        {
            enc_mark_base(&mut tags, ins, 1, d);
            let (kind, t, _) = enc_operand(&tags, ins, 1, d);
            if kind == 2 {
                modes.push((ins.ip(), 2));
            }
            let dst = ins.op_register(0);
            set_tag(&mut tags, dst, if kind == 1 { t } else { STag::None });
            continue;
        }
        if m == Mnemonic::Mov
            && oc == 2
            && ins.op_kind(0) == OpKind::Register
            && ins.op_kind(1) == OpKind::Register
        {
            let dst = ins.op_register(0);
            let src = ins.op_register(1);
            if gpr_idx(dst) == gpr_idx(src) {
                set_tag(&mut tags, dst, STag::None);
            } else {
                let t = tag_of(&tags, src);
                set_tag(&mut tags, dst, t);
            }
            continue;
        }
        if m == Mnemonic::Mov
            && oc == 2
            && ins.op_kind(0) == OpKind::Memory
            && ins.op_kind(1) == OpKind::Register
        {
            let base = ins.memory_base();
            let index = ins.memory_index();
            let disp = ins.memory_displacement64() as i32 as i64;
            let st = tag_of(&tags, ins.op_register(1));
            if base != Register::None && base != Register::RIP {
                let bt = tag_of(&tags, base);
                let addr_is_field = disp == d
                    || (disp == 0
                        && index == Register::None
                        && matches!(bt, STag::Addr | STag::PtrAddr));
                if addr_is_field {
                    match st {
                        STag::AddrMinusV => modes.push((ins.ip(), 2)),
                        STag::AddrPlusV => modes.push((ins.ip(), 1)),
                        STag::AddrXorV => modes.push((ins.ip(), 3)),
                        _ => {}
                    }
                }
            }
            continue;
        }
        if m == Mnemonic::Xor
            && oc == 2
            && ins.op_kind(0) == OpKind::Register
            && ins.op_kind(1) == OpKind::Register
            && gpr_idx(ins.op_register(0)) == gpr_idx(ins.op_register(1))
        {
            set_tag(&mut tags, ins.op_register(0), STag::None);
            continue;
        }
        if matches!(m, Mnemonic::Sub | Mnemonic::Add | Mnemonic::Xor)
            && oc == 2
            && ins.op_kind(0) == OpKind::Register
        {
            let dst = ins.op_register(0);
            let dt = tag_of(&tags, dst);
            let (sk, st, imm) = enc_operand(&tags, ins, 1, d);
            if sk == 2 {
                modes.push((ins.ip(), 2));
                set_tag(&mut tags, dst, STag::None);
                continue;
            }
            if sk == 3 {
                if m == Mnemonic::Sub && dt == STag::StoredMinusBase && imm == d {
                    modes.push((ins.ip(), 1));
                    set_tag(&mut tags, dst, STag::None);
                } else if m == Mnemonic::Add && dt == STag::StoredMinusBase {
                    set_tag(&mut tags, dst, STag::None);
                } else if m == Mnemonic::Add && dt == STag::StoredPlusBase && imm == d {
                    modes.push((ins.ip(), 4));
                    set_tag(&mut tags, dst, STag::None);
                } else if m == Mnemonic::Add && dt == STag::BaseMinusS && imm > 0 {
                    set_tag(&mut tags, dst, STag::AddrMinusV);
                    modes.push((ins.ip(), 2));
                } else if m == Mnemonic::Add && dt == STag::Stored && imm == d {
                    set_tag(&mut tags, dst, STag::StoredPlusImm);
                } else if m == Mnemonic::Sub && dt == STag::Stored && imm == d {
                    set_tag(&mut tags, dst, STag::StoredMinusImm);
                } else if m == Mnemonic::Add && dt == STag::None && imm == d {
                    set_tag(&mut tags, dst, STag::PtrAddr);
                } else if dt != STag::None {
                    set_tag(&mut tags, dst, STag::None);
                }
                continue;
            }
            match m {
                Mnemonic::Sub => {
                    if dt == STag::Stored && matches!(st, STag::Addr | STag::PtrAddr) {
                        modes.push((ins.ip(), 1));
                        set_tag(&mut tags, dst, STag::None);
                    } else if matches!(dt, STag::Addr | STag::PtrAddr) && st == STag::Stored {
                        modes.push((ins.ip(), 2));
                        set_tag(&mut tags, dst, STag::None);
                    } else if dt == STag::Base && st == STag::Stored {
                        set_tag(&mut tags, dst, STag::BaseMinusS);
                    } else if dt == STag::Stored && st == STag::Base {
                        set_tag(&mut tags, dst, STag::StoredMinusBase);
                    } else if dt == STag::StoredMinusBase && st == STag::None {
                        set_tag(&mut tags, dst, STag::StoredMinusBase);
                    } else if matches!(dt, STag::Addr | STag::PtrAddr) && st == STag::None {
                        set_tag(&mut tags, dst, STag::AddrMinusV);
                    } else if matches!(
                        dt,
                        STag::None | STag::Base | STag::Stored | STag::Addr | STag::PtrAddr
                    ) && st == STag::Stored
                    {
                        if dt == STag::Base {
                            set_tag(&mut tags, dst, STag::BaseMinusS);
                        } else {
                            set_tag(&mut tags, dst, STag::IdxMinusS);
                            if dt == STag::Stored {
                                set_tag(&mut tags, dst, STag::None);
                            }
                        }
                    } else {
                        set_tag(&mut tags, dst, STag::None);
                    }
                }
                Mnemonic::Add => {
                    let da = matches!(dt, STag::Addr | STag::PtrAddr);
                    let sa = matches!(st, STag::Addr | STag::PtrAddr);
                    if dt == STag::StoredPlusImm && st == STag::Base {
                        modes.push((ins.ip(), 4));
                        set_tag(&mut tags, dst, STag::None);
                    } else if dt == STag::StoredPlusBase && st == STag::None {
                        set_tag(&mut tags, dst, STag::StoredPlusBase);
                    } else if (dt == STag::Stored && st == STag::Base)
                        || (dt == STag::Base && st == STag::Stored)
                    {
                        set_tag(&mut tags, dst, STag::StoredPlusBase);
                    } else if (da || dt == STag::Stored) && (sa || st == STag::Stored) && dt != st {
                        if (da && st == STag::Stored) || (dt == STag::Stored && sa) {
                            modes.push((ins.ip(), 4));
                        }
                        set_tag(&mut tags, dst, STag::None);
                    } else if da && st == STag::None {
                        set_tag(&mut tags, dst, STag::AddrPlusV);
                    } else {
                        set_tag(&mut tags, dst, STag::None);
                    }
                }
                Mnemonic::Xor => {
                    if (matches!(dt, STag::Addr | STag::PtrAddr) && st == STag::Stored)
                        || (dt == STag::Stored && matches!(st, STag::Addr | STag::PtrAddr))
                    {
                        modes.push((ins.ip(), 3));
                        set_tag(&mut tags, dst, STag::None);
                    } else if matches!(dt, STag::Addr | STag::PtrAddr) && st == STag::None {
                        set_tag(&mut tags, dst, STag::AddrXorV);
                    } else {
                        set_tag(&mut tags, dst, STag::None);
                    }
                }
                _ => {}
            }
        }
    }
    modes
}

fn classify_enc(insns: &[Instruction], d: i64) -> Vec<u8> {
    classify_enc_tracked(insns, d, false)
        .into_iter()
        .map(|(_, m)| m)
        .collect()
}

fn classify_enc_at(img: &[u8], site: u64, row: &EncRow) -> Option<u8> {
    let plen = row.len as usize;
    let s = usize::try_from(site).ok()?;
    if s + plen > img.len() {
        return None;
    }
    let mut insns: Vec<Instruction> = Vec::new();
    let mut dec = Decoder::with_ip(64, &img[s..s + plen], site, DecoderOptions::NONE);
    let mut used = 0usize;
    while used < plen {
        let ins = dec.decode();
        if ins.is_invalid() || ins.len() == 0 {
            return None;
        }
        used += ins.len() as usize;
        insns.push(ins);
        if insns.len() > 64 {
            return None;
        }
    }
    if used != plen {
        return None;
    }
    let di = *insns.get(row.d_insn as usize)?;
    let d: i64 = if row.d_kind == 0 {
        let mut dv = None;
        for k in 0..di.op_count() {
            if di.op_kind(k) == OpKind::Memory {
                dv = Some(di.memory_displacement64() as i32 as i64);
                break;
            }
        }
        dv?
    } else {
        let mut dv = None;
        for k in 0..di.op_count() {
            if let Ok(v) = di.try_immediate(k) {
                dv = Some(v as i32 as i64);
                break;
            }
        }
        dv?
    };
    classify_enc(&insns, d).into_iter().next()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct EncSite {
    addr: u64,
    mode: u8,
    disp: i64,
    store: bool,
}

fn enc_merged_range_containing(d: &Dumper, va: u64) -> Option<(u64, u64)> {
    let ft = &d.func_table;
    if ft.is_empty() || va >= d.img.len() as u64 {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = ft.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        if ft[mid].0 <= va {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        return None;
    }
    let mut first = lo - 1;
    if va >= ft[first].1 {
        return None;
    }
    let mut start = ft[first].0;
    let mut end = ft[first].1;
    while first > 0 {
        let (pb, pe) = ft[first - 1];
        if pe >= start {
            if pb < start {
                start = pb;
            }
            if pe > end {
                end = pe;
            }
            first -= 1;
        } else {
            break;
        }
    }
    let mut idx = lo;
    while idx < ft.len() {
        let (b, e) = ft[idx];
        if b <= end {
            if e > end {
                end = e;
            }
            idx += 1;
        } else {
            break;
        }
    }
    Some((start, end))
}

fn enc_find_jmp_sources(d: &Dumper, target: u64) -> Vec<u64> {
    let img = &d.img;
    let lo = d.code_lo as usize;
    let hi = (d.code_hi as usize).min(img.len());
    if lo >= hi || target == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut i = lo;
    while i + 5 <= hi {
        if img[i] == 0xE9 {
            let rel = i32::from_le_bytes([
                img[i + 1],
                img[i + 2],
                img[i + 3],
                img[i + 4],
            ]) as i64;
            let t = i as i64 + 5 + rel;
            if t > 0 && t as u64 == target {
                if let Some(ins) = decode_at(img, i as u64) {
                    if ins.mnemonic() == Mnemonic::Jmp {
                        out.push(i as u64);
                    }
                }
            }
        }
        i += 1;
    }
    out
}

fn enc_self_recursive_functions(d: &Dumper) -> Vec<(u64, u64)> {
    let img = &d.img;
    let lo = d.code_lo as usize;
    let hi = (d.code_hi as usize).min(img.len());
    if lo >= hi || d.func_table.is_empty() {
        return Vec::new();
    }
    let starts: Vec<u64> = d.func_table.iter().map(|x| x.0).collect();
    let mut found: BTreeSet<u64> = BTreeSet::new();
    let mut i = lo;
    while i + 5 <= hi {
        if img[i] == 0xE8 {
            let rel = i32::from_le_bytes([
                img[i + 1],
                img[i + 2],
                img[i + 3],
                img[i + 4],
            ]) as i64;
            let t = i as i64 + 5 + rel;
            if t > 0 && (t as u64) >= d.code_lo && (t as u64) < d.code_hi {
                let tu = t as u64;
                if starts.binary_search(&tu).is_ok() {
                    if let Some((fs, _fe)) = enc_merged_range_containing(d, i as u64) {
                        if fs == tu {
                            found.insert(tu);
                        }
                    }
                }
            }
        }
        i += 1;
    }
    let mut out = Vec::new();
    for f in found {
        if let Some((s, e)) = enc_merged_range_containing(d, f) {
            if e.saturating_sub(s) <= 0x400 {
                out.push((s, e));
            }
        }
    }
    out
}

fn enc_function_end(d: &Dumper, start: u64) -> Option<u64> {
    let ft = &d.func_table;
    if ft.is_empty() {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = ft.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        if ft[mid].0 <= start {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        return None;
    }
    let (b0, e0) = ft[lo - 1];
    if start < b0 || start >= e0 {
        return None;
    }
    let mut end = e0;
    let mut idx = lo;
    while idx < ft.len() {
        let (b, e) = ft[idx];
        if b <= end {
            if e > end {
                end = e;
            }
            idx += 1;
        } else {
            break;
        }
    }
    Some(end)
}

fn enc_disasm_function(d: &Dumper, start: u64) -> Vec<Instruction> {
    let img = &d.img;
    let known = enc_function_end(d, start);
    let limit = match known {
        Some(e) => e.min(img.len() as u64),
        None => (start + 0x8000).min(img.len() as u64),
    };
    let mut out = Vec::new();
    let mut pos = start;
    while pos < limit && pos < img.len() as u64 {
        let ins = match decode_at(img, pos) {
            Some(i) => i,
            None => break,
        };
        if ins.mnemonic() == Mnemonic::Int3 {
            break;
        }
        let len = ins.len() as u64;
        if len == 0 {
            break;
        }
        out.push(ins);
        pos += len;
    }
    out
}

fn enc_candidate_disps(insns: &[Instruction]) -> Vec<i64> {
    let mut set: BTreeSet<i64> = BTreeSet::new();
    for ins in insns {
        let m = ins.mnemonic();
        if matches!(
            m,
            Mnemonic::Call | Mnemonic::Ret | Mnemonic::Jmp | Mnemonic::Int3
        ) {
            continue;
        }
        for k in 0..ins.op_count() {
            if ins.op_kind(k) == OpKind::Memory {
                let base = ins.memory_base();
                let disp = ins.memory_displacement64() as i32 as i64;
                if base != Register::None
                    && base != Register::RIP
                    && base != Register::RSP
                    && base != Register::RBP
                    && disp > 0
                    && disp <= 0x10000
                {
                    set.insert(disp);
                }
            }
        }
        if matches!(m, Mnemonic::Add | Mnemonic::Sub) {
            for k in 0..ins.op_count() {
                if let Ok(v) = ins.try_immediate(k) {
                    let dv = v as i64;
                    if dv > 0 && dv <= 0x10000 {
                        set.insert(dv);
                    }
                }
            }
        }
    }
    set.into_iter().collect()
}

fn scan_enc_sites(d: &Dumper, start: u64) -> Vec<EncSite> {
    let insns = enc_disasm_function(d, start);
    let mut sites: BTreeSet<(u64, u8, i64)> = BTreeSet::new();
    for dv in enc_candidate_disps(&insns) {
        for (addr, mode) in classify_enc_tracked(&insns, dv, true) {
            sites.insert((addr, mode, dv));
        }
    }
    sites
        .into_iter()
        .map(|(addr, mode, disp)| {
            let store = decode_at(&d.img, addr)
                .map(|i| {
                    i.mnemonic() == Mnemonic::Mov
                        && i.op_count() >= 1
                        && i.op_kind(0) == OpKind::Memory
                        && i.memory_base() != Register::RIP
                })
                .unwrap_or(false);
            EncSite {
                addr,
                mode,
                disp,
                store,
            }
        })
        .collect()
}

fn enc_collapse_field_sites(sites: &[EncSite]) -> Vec<EncSite> {
    let mut seen: BTreeSet<(u8, i64)> = BTreeSet::new();
    let mut out: Vec<EncSite> = Vec::new();
    for s in sites {
        if seen.insert((s.mode, s.disp)) {
            out.push(*s);
        }
    }
    out
}

fn enc_insn_has_offset(ins: &Instruction, target: i64) -> bool {
    if target <= 0 {
        return false;
    }
    for k in 0..ins.op_count() {
        match ins.op_kind(k) {
            OpKind::Memory => {
                let base = ins.memory_base();
                if base == Register::RIP
                    || base == Register::RSP
                    || base == Register::RBP
                {
                    continue;
                }
                if ins.memory_displacement64() as i32 as i64 == target {
                    return true;
                }
            }
            OpKind::Register => {}
            _ => {
                if let Ok(v) = ins.try_immediate(k) {
                    if v as i32 as i64 == target {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn enc_site_window(d: &Dumper, addr: u64) -> Vec<Instruction> {
    if let Some((fs, _fe)) = enc_merged_range_containing(d, addr) {
        let insns = enc_disasm_function(d, fs);
        if let Some(idx) = insns.iter().position(|i| i.ip() == addr) {
            return insns[idx..].to_vec();
        }
    }
    let mut out = Vec::new();
    let mut pos = addr;
    let img_len = d.img.len() as u64;
    while pos < img_len && out.len() < 32 {
        let ins = match decode_at(&d.img, pos) {
            Some(i) => i,
            None => break,
        };
        let len = ins.len() as u64;
        if len == 0 {
            break;
        }
        out.push(ins);
        pos += len;
    }
    out
}

fn enc_site_has_string_data_offset(d: &Dumper, site: &EncSite) -> bool {
    let target = site.disp + 0x18;
    if target <= 0 {
        return false;
    }
    let win = enc_site_window(d, site.addr);
    for (i, ins) in win.iter().take(10).enumerate() {
        if i > 0
            && matches!(
                ins.mnemonic(),
                Mnemonic::Ret | Mnemonic::Jmp | Mnemonic::Int3
            )
        {
            break;
        }
        if enc_insn_has_offset(ins, target) {
            return true;
        }
    }
    false
}

fn enc_site_looks_like_source_decode(d: &Dumper, site: &EncSite) -> bool {
    let win = enc_site_window(d, site.addr);
    let mut has_len = false;
    let mut has_data = false;
    for ins in win.iter().skip(1).take(10) {
        if match ins.mnemonic() {
            Mnemonic::Ret | Mnemonic::Jmp | Mnemonic::Int3 | Mnemonic::Call => true,
            _ => false,
        } {
            break;
        }
        if enc_insn_has_offset(ins, 0x14) {
            has_len = true;
        }
        if enc_insn_has_offset(ins, 0x18) {
            has_data = true;
        }
    }
    has_len && has_data
}

fn enc_decoded_span(d: &Dumper, start: u64) -> u64 {
    let insns = enc_disasm_function(d, start);
    match insns.last() {
        Some(last) => last.ip() + last.len() as u64 - start,
        None => 0,
    }
}

fn enc_set_token(out: &mut [Option<u8>], name: &str, mode: Option<u8>) {
    let mode = match mode {
        Some(m) if (1..=4).contains(&m) => m,
        _ => return,
    };
    if let Some(r) = K_ENC_ROWS.iter().find(|r| r.name == name) {
        let tok = r.tok as usize;
        if tok < out.len() {
            out[tok] = Some(mode);
        }
    }
}

fn enc_anchor_rva(names: &[String], slots: &[Slot], qual: &str) -> u64 {
    names
        .iter()
        .position(|n| n == qual)
        .map(|i| slots[i].rva)
        .unwrap_or(0)
}

fn resolve_enc_semantic(d: &Dumper, names: &[String], slots: &[Slot]) -> Vec<Option<u8>> {
    let mut out: Vec<Option<u8>> = vec![None; K_WIT_ROWS.len()];

    let free_rva = enc_anchor_rva(names, slots, "Oreo::Luau::LuaFFreeproto");
    if free_rva != 0 {
        let sites = enc_collapse_field_sites(&scan_enc_sites(d, free_rva));
        let order = [
            "PROTO_LINEINFO",
            "PROTO_LOCVARS",
            "PROTO_UPVALUES",
            "PROTO_DEBUGINSN",
            "PROTO_TYPEINFO",
        ];
        if sites.len() >= order.len() {
            for (i, name) in order.iter().enumerate() {
                enc_set_token(&mut out, name, Some(sites[i].mode));
            }
        }
    }

    let runerror_rva = enc_anchor_rva(names, slots, "Oreo::Luau::LuaGRunerror");
    if runerror_rva != 0 {
        for c in enc_direct_callees(d, runerror_rva) {
            let cs = scan_enc_sites(d, c);
            if cs.is_empty() {
                continue;
            }
            let mut best_sub: Option<(bool, u64, u8)> = None;
            for cc in enc_direct_callees(d, c) {
                let ccs = scan_enc_sites(d, cc);
                if ccs.is_empty() {
                    continue;
                }
                let collapsed = enc_collapse_field_sites(&ccs);
                let mode = match collapsed.first() {
                    Some(s) => s.mode,
                    None => continue,
                };
                let leaf = enc_direct_callees(d, cc).is_empty();
                let span = enc_decoded_span(d, cc);
                let better = match best_sub {
                    None => true,
                    Some((bleaf, bspan, _)) => {
                        (leaf && !bleaf) || (leaf == bleaf && span < bspan)
                    }
                };
                if better {
                    best_sub = Some((leaf, span, mode));
                }
            }
            if let Some((_, _, abs_mode)) = best_sub {
                enc_set_token(&mut out, "PROTO_ABSLINEINFO", Some(abs_mode));
                let collapsed = enc_collapse_field_sites(&cs);
                let src = collapsed
                    .iter()
                    .find(|s| enc_site_looks_like_source_decode(d, s))
                    .or_else(|| collapsed.first())
                    .copied();
                if let Some(s) = src {
                    enc_set_token(&mut out, "PROTO_SOURCE", Some(s.mode));
                }
                break;
            }
        }
    }

    let traceback_rva = enc_anchor_rva(names, slots, "Oreo::Luau::LuaBTraceback");
    if traceback_rva != 0 {
        for c in enc_direct_callees(d, traceback_rva) {
            let cs = scan_enc_sites(d, c);
            if cs.is_empty() {
                continue;
            }
            let collapsed = enc_collapse_field_sites(&cs);
            if let Some(s) = collapsed
                .iter()
                .find(|s| enc_site_has_string_data_offset(d, s))
            {
                enc_set_token(&mut out, "PROTO_DEBUGNAME", Some(s.mode));
                break;
            }
        }
    }

    let setmeta_rva = enc_anchor_rva(names, slots, "Oreo::Luau::LuaBSetmetatable");
    if setmeta_rva != 0 {
        let collapsed = enc_collapse_field_sites(&scan_enc_sites(d, setmeta_rva));
        if let Some(s) = collapsed.first() {
            enc_set_token(&mut out, "UDATA_META", Some(s.mode));
        }
    }

    let resume_rva = enc_anchor_rva(names, slots, "Oreo::Luau::LuaResume");
    if resume_rva != 0 {
        let collapsed = enc_collapse_field_sites(&scan_enc_sites(d, resume_rva));
        if let Some(s) = collapsed.first() {
            enc_set_token(&mut out, "CLOSURE_CONT", Some(s.mode));
        }
    }

    if free_rva != 0 {
        let mut chosen: Option<Vec<EncSite>> = None;
        for j in enc_find_jmp_sources(d, free_rva) {
            let (fs, _fe) = match enc_merged_range_containing(d, j) {
                Some(x) => x,
                None => continue,
            };
            let collapsed = enc_collapse_field_sites(&scan_enc_sites(d, fs));
            if collapsed.len() >= 2 {
                chosen = Some(collapsed);
                break;
            }
            if chosen.is_none() && !collapsed.is_empty() {
                chosen = Some(collapsed);
            }
        }
        if let Some(c) = chosen {
            enc_set_token(&mut out, "LSTATE_STACKSIZE", Some(c[0].mode));
            if c.len() >= 2 {
                enc_set_token(&mut out, "TSTRING_HASH", Some(c[1].mode));
            }
        }
    }

    let mut best_userdata: Option<(u64, u8)> = None;
    for (fs, fe) in enc_self_recursive_functions(d) {
        let ss = scan_enc_sites(d, fs);
        let stores: Vec<EncSite> = ss
            .iter()
            .filter(|s| s.store)
            .copied()
            .collect();
        let collapsed = enc_collapse_field_sites(&stores);
        if collapsed.len() != 1 {
            continue;
        }
        let span = fe.saturating_sub(fs);
        if best_userdata.map(|(b, _)| span < b).unwrap_or(true) {
            best_userdata = Some((span, collapsed[0].mode));
        }
    }
    if let Some((_, mode)) = best_userdata {
        enc_set_token(&mut out, "PROTO_USERDATA", Some(mode));
    }

    out
}

fn enc_direct_callees(d: &Dumper, start: u64) -> Vec<u64> {
    let insns = enc_disasm_function(d, start);
    let mut out: Vec<u64> = Vec::new();
    for ins in insns {
        if ins.mnemonic() != Mnemonic::Call || ins.op_count() < 1 {
            continue;
        }
        match ins.op0_kind() {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                let t = ins.near_branch_target();
                if t >= d.code_lo && t < d.code_hi && t < d.img.len() as u64 && !out.contains(&t) {
                    out.push(t);
                }
            }
            _ => {}
        }
    }
    out
}

fn debug_enc_semantics(d: &Dumper, names: &[String], slots: &[Slot]) {
    if std::env::var_os("OREO_ENC_DEBUG").is_none() {
        return;
    }
    let mut r2q: HashMap<u64, &str> = HashMap::new();
    for (i, q) in names.iter().enumerate() {
        if slots[i].rva != 0 {
            r2q.insert(slots[i].rva, q.as_str());
        }
    }
    let quals = [
        "Oreo::Luau::LuaFFreeproto",
        "Oreo::Luau::LuaGRunerror",
        "Oreo::Luau::LuaBTraceback",
        "Oreo::Luau::LuaBSetmetatable",
        "Oreo::Luau::LuaResume",
        "Oreo::Luau::LuaCDump",
        "Oreo::Luau::RequireBypassFn",
    ];
    for q in quals {
        let rva = names
            .iter()
            .position(|n| n == q)
            .map(|i| slots[i].rva)
            .unwrap_or(0);
        if rva == 0 {
            println!("  enc-debug {} unresolved", q);
            continue;
        }
        let sites = scan_enc_sites(d, rva);
        println!(
            "  enc-debug {} @ {:#x} sites {}: {:?}",
            q,
            rva,
            sites.len(),
            sites
                .iter()
                .map(|s| (format!("{:#x}", s.addr), s.mode, format!("{:#x}", s.disp)))
                .collect::<Vec<_>>()
        );
        let callees = enc_direct_callees(d, rva);
        for c in callees {
            let cs = scan_enc_sites(d, c);
            if !cs.is_empty() {
                println!(
                    "    callee {:#x} {} sites {}: {:?}",
                    c,
                    r2q.get(&c).copied().unwrap_or(""),
                    cs.len(),
                    cs.iter()
                        .map(|s| (format!("{:#x}", s.addr), s.mode, format!("{:#x}", s.disp)))
                        .collect::<Vec<_>>()
                );
                if q == "Oreo::Luau::LuaGRunerror" {
                    for cc in enc_direct_callees(d, c) {
                        let ccs = scan_enc_sites(d, cc);
                        if !ccs.is_empty() {
                            println!(
                                "      subcallee {:#x} {} sites {}: {:?} collapsed {:?}",
                                cc,
                                r2q.get(&cc).copied().unwrap_or(""),
                                ccs.len(),
                                ccs.iter()
                                    .map(|s| (
                                        format!("{:#x}", s.addr),
                                        s.mode,
                                        format!("{:#x}", s.disp),
                                        s.store
                                    ))
                                    .collect::<Vec<_>>(),
                                enc_collapse_field_sites(&ccs)
                                    .iter()
                                    .map(|s| (format!("{:#x}", s.addr), s.mode, format!("{:#x}", s.disp)))
                                    .collect::<Vec<_>>()
                            );
                        }
                    }
                }
            }
        }
    }
    let free_rva = names
        .iter()
        .position(|n| n == "Oreo::Luau::LuaFFreeproto")
        .map(|i| slots[i].rva)
        .unwrap_or(0);
    if free_rva != 0 {
        for j in enc_find_jmp_sources(d, free_rva) {
            if let Some((fs, fe)) = enc_merged_range_containing(d, j) {
                let ss = scan_enc_sites(d, fs);
                println!(
                    "  enc-debug jmp-to-free @ {:#x} in {:#x}..{:#x} sites {}: {:?} collapsed {:?}",
                    j,
                    fs,
                    fe,
                    ss.len(),
                    ss.iter()
                        .map(|s| (
                            format!("{:#x}", s.addr),
                            s.mode,
                            format!("{:#x}", s.disp),
                            s.store
                        ))
                        .collect::<Vec<_>>(),
                    enc_collapse_field_sites(&ss)
                        .iter()
                        .map(|s| (format!("{:#x}", s.addr), s.mode, format!("{:#x}", s.disp)))
                        .collect::<Vec<_>>()
                );
            }
        }
    }
    for (fs, fe) in enc_self_recursive_functions(d) {
        let ss = scan_enc_sites(d, fs);
        let enc_stores: Vec<_> = ss.iter().filter(|s| s.store).collect();
        if !enc_stores.is_empty() {
            println!(
                "  enc-debug self-rec {:#x}..{:#x} size {:#x} sites {} stores {}: {:?}",
                fs,
                fe,
                fe - fs,
                ss.len(),
                enc_stores.len(),
                ss.iter()
                    .map(|s| (
                        format!("{:#x}", s.addr),
                        s.mode,
                        format!("{:#x}", s.disp),
                        s.store
                    ))
                    .collect::<Vec<_>>()
            );
        }
    }
}

fn decode_witness_disp(img: &[u8], off: usize) -> Option<u32> {
    let ins = decode_at(img, off as u64)?;
    for k in 0..ins.op_count() {
        if ins.op_kind(k) == OpKind::Memory {
            let base = ins.memory_base();
            if base != Register::None && base != Register::RIP {
                return Some((ins.memory_displacement64() & 0xFFFF_FFFF) as u32);
            }
        }
    }
    None
}

fn masked_eq(seg: &[u8], pat: &[u8], mask: &[u8]) -> bool {
    for i in 0..seg.len() {
        if mask[i] == 1 && seg[i] != pat[i] {
            return false;
        }
    }
    true
}

fn substitute_structs(
    locals: &[Option<i64>],
    enc_by_tok: &[Option<u8>],
) -> (String, usize, usize) {
    let tmpl = K_STRUCT_TMPL;
    let mut out = String::with_capacity(tmpl.len() + 1024);
    let mut i = 0usize;
    let mut fok = 0usize;
    let mut eok = 0usize;
    while i < tmpl.len() {
        let rest = &tmpl[i..];
        let bytes = rest.as_bytes();
        if bytes.len() >= 4
            && bytes[0] == b'@'
            && bytes[1] == b'@'
            && (bytes[2] == b'F' || bytes[2] == b'E')
        {
            let kind = bytes[2];
            let mut j = 3usize;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > 3
                && j + 1 < bytes.len()
                && bytes[j] == b'@'
                && bytes[j + 1] == b'@'
            {
                let id: usize = rest[3..j].parse().unwrap_or(usize::MAX);
                if kind == b'F' {
                    match locals.get(id).copied().flatten() {
                        Some(v) => {
                            out.push_str(&format!("// +0x{:X}", v));
                            fok += 1;
                        }
                        None => out.push_str("// +0x?"),
                    }
                } else {
                    match enc_by_tok.get(id).copied().flatten() {
                        Some(m) => {
                            out.push_str(&format!("vmval{}", m));
                            eok += 1;
                        }
                        None => out.push_str("vmval0"),
                    }
                }
                i += j + 2;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, fok, eok)
}

struct StructRes {
    body: String,
    locals: Vec<Option<i64>>,
    enc_by_tok: Vec<Option<u8>>,
    fields_ok: usize,
    fields_total: usize,
    witness_ok: usize,
    witness_total: usize,
    witness_conflicts: usize,
    enc_ok: usize,
    enc_total: usize,
}

fn resolve_structs(d: &Dumper, progress: &mut Progress) -> StructRes {
    let img = &d.img;
    let nw = K_WIT_ROWS.len();
    let ne = K_ENC_ROWS.len();
    let n = nw + ne;
    let mut next: Vec<[i32; 256]> = Vec::new();
    next.push([-1i32; 256]);
    let mut fail: Vec<i32> = vec![0];
    let mut term: Vec<i32> = vec![-1];
    let mut term_next: Vec<i32> = vec![-1; n];
    let mut aoff = vec![0usize; n];
    let mut alen = vec![0usize; n];
    for id in 0..n {
        let anchor: &[u8] = if id < nw {
            let r = &K_WIT_ROWS[id];
            if r.kind != 1 && r.kind != 2 {
                continue;
            }
            aoff[id] = r.ao as usize;
            alen[id] = r.al as usize;
            let o = r.off as usize + r.ao as usize;
            &K_WIT_BYTES[o..o + r.al as usize]
        } else {
            let r = &K_ENC_ROWS[id - nw];
            aoff[id] = r.ao as usize;
            alen[id] = r.al as usize;
            let o = r.off as usize + r.ao as usize;
            &K_ENC_BYTES[o..o + r.al as usize]
        };
        let mut v = 0i32;
        for &c in anchor {
            let ci = c as usize;
            let mut u = next[v as usize][ci];
            if u < 0 {
                u = next.len() as i32;
                next[v as usize][ci] = u;
                next.push([-1i32; 256]);
                fail.push(0);
                term.push(-1);
            }
            v = u;
        }
        term_next[id] = term[v as usize];
        term[v as usize] = id as i32;
    }
    let mut order: Vec<i32> = Vec::new();
    for c in 0..256 {
        let u = next[0][c];
        if u < 0 {
            next[0][c] = 0;
        } else {
            fail[u as usize] = 0;
            order.push(u);
        }
    }
    let mut oi = 0usize;
    while oi < order.len() {
        let v = order[oi] as usize;
        for c in 0..256 {
            let u = next[v][c];
            if u < 0 {
                next[v][c] = next[fail[v] as usize][c];
            } else {
                fail[u as usize] = next[fail[v] as usize][c];
                order.push(u);
            }
        }
        oi += 1;
    }

    let mut wraw: Vec<Option<u32>> = vec![None; nw];
    let mut whits: Vec<u16> = vec![0; nw];
    let mut wbad: Vec<bool> = vec![false; nw];
    let mut wconflicts = 0usize;
    let mut esite: Vec<Option<u64>> = vec![None; ne];
    let mut ebad: Vec<bool> = vec![false; ne];
    let mut state = 0i32;
    for (i, &b) in img.iter().enumerate() {
        if (i & 0x3FFFF) == 0 {
            progress.tick(i as u64, "struct witnesses");
        }
        state = next[state as usize][b as usize];
        let mut t = term[state as usize];
        while t >= 0 {
            let ti = t as usize;
            let al = alen[ti];
            let ao = aoff[ti];
            let end = i + 1;
            if al > 0 && end >= al {
                let apos = end - al;
                if apos >= ao {
                    let cand = apos - ao;
                    if ti < nw {
                        let r = &K_WIT_ROWS[ti];
                        let plen = r.len as usize;
                        if !wbad[ti] && cand + plen <= img.len() {
                            let off = r.off as usize;
                            if masked_eq(
                                &img[cand..cand + plen],
                                &K_WIT_BYTES[off..off + plen],
                                &K_WIT_MASK[off..off + plen],
                            ) {
                                match decode_witness_disp(img, cand) {
                                    Some(v) if (v as u64) <= MAX_LAY_OFFSET => {
                                        if let Some(prev) = wraw[ti] {
                                            if prev != v {
                                                wbad[ti] = true;
                                                wraw[ti] = None;
                                                wconflicts += 1;
                                            } else {
                                                whits[ti] = whits[ti].saturating_add(1);
                                            }
                                        } else {
                                            wraw[ti] = Some(v);
                                            whits[ti] = whits[ti].saturating_add(1);
                                        }
                                    }
                                    _ => {
                                        wbad[ti] = true;
                                        wraw[ti] = None;
                                        wconflicts += 1;
                                    }
                                }
                            }
                        }
                    } else if !ebad[ti - nw] {
                        let j = ti - nw;
                        let r = &K_ENC_ROWS[j];
                        let plen = r.len as usize;
                        if cand + plen <= img.len() {
                            let off = r.off as usize;
                            if masked_eq(
                                &img[cand..cand + plen],
                                &K_ENC_BYTES[off..off + plen],
                                &K_ENC_MASK[off..off + plen],
                            ) {
                                if esite[j].is_none() {
                                    esite[j] = Some(cand as u64);
                                } else {
                                    ebad[j] = true;
                                    esite[j] = None;
                                }
                            }
                        }
                    }
                }
            }
            t = term_next[ti];
        }
    }
    progress.finish(img.len() as u64, "struct witnesses");

    let mut locals: Vec<Option<i64>> = vec![None; nw];
    for i in 0..nw {
        let r = &K_WIT_ROWS[i];
        let mut base: Option<i64> = None;
        if r.kind == 0 {
            base = Some(0);
        } else if r.kind == 1 {
            base = wraw[i].map(|v| v as i64);
        }
        locals[i] = base;
    }
    for _ in 0..nw {
        let mut changed = false;
        for i in 0..nw {
            if locals[i].is_some() {
                continue;
            }
            let r = &K_WIT_ROWS[i];
            let v = if r.kind == 2 {
                match (
                    wraw[i],
                    if r.parent >= 0 { locals[r.parent as usize] } else { None },
                ) {
                    (Some(uv), Some(pl)) => Some(uv as i64 - pl),
                    _ => None,
                }
            } else if r.kind == 3 {
                if r.parent >= 0 {
                    locals[r.parent as usize].map(|b| b + r.delta as i64)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(x) = v {
                if x >= 0 && (x as u64) <= MAX_LAY_OFFSET {
                    locals[i] = Some(x);
                    changed = true;
                } else if r.kind == 2 || r.kind == 3 {
                    wconflicts += 1;
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut enc_by_tok: Vec<Option<u8>> = vec![None; nw];
    for j in 0..ne {
        if ebad[j] {
            continue;
        }
        if let Some(site) = esite[j] {
            let r = &K_ENC_ROWS[j];
            if let Some(m) = classify_enc_at(img, site, r) {
                enc_by_tok[r.tok as usize] = Some(m);
            }
        }
    }
    let mut witness_ok = 0usize;
    let mut witness_total = 0usize;
    for i in 0..nw {
        let r = &K_WIT_ROWS[i];
        if r.kind == 1 || r.kind == 2 {
            witness_total += 1;
            if locals[i].is_some() && whits[i] > 0 {
                witness_ok += 1;
            }
        }
    }
    let (body, fsub, esub) = substitute_structs(&locals, &enc_by_tok);
    StructRes {
        body,
        locals,
        enc_by_tok,
        fields_ok: fsub,
        fields_total: nw,
        witness_ok,
        witness_total,
        witness_conflicts: wconflicts,
        enc_ok: esub,
        enc_total: ne,
    }
}

fn scan_fflags(img: &[u8], b: &Bounds) -> Vec<(String, u64)> {
    let base = pe_image_base(img);
    let r_lo = b.rdata_lo.min(img.len() as u64);
    let r_hi = b.rdata_hi.min(img.len() as u64);
    let d_lo = b.data_lo.min(img.len() as u64);
    let d_hi = b.data_hi.min(img.len() as u64);
    if r_hi <= r_lo || d_hi <= d_lo {
        return Vec::new();
    }
    let mut flags: HashMap<String, u64> = HashMap::new();
    let mut a = (r_lo + 7) & !7u64;
    while a + 32 <= r_hi {
        let off = a as usize;
        let nptr = rd64(img, off);
        if nptr >= base + r_lo && nptr < base + r_hi {
            let nr = (nptr - base) as usize;
            let end = (nr + 129).min(r_hi as usize);
            if nr < end {
                if let Some(nul) = img[nr..end].iter().position(|&c| c == 0) {
                    let name_bytes = &img[nr..nr + nul];
                    if valid_flag_name(name_bytes) {
                        let qlen = rd64(img, off + 8);
                        if qlen == nul as u64 {
                            let vptr = rd64(img, off + 16);
                            if vptr >= base + d_lo && vptr < base + d_hi {
                                let meta = rd64(img, off + 24);
                                let lo = meta & 0xFFFF_FFFF;
                                let hi = meta >> 32;
                                if lo != 0 && lo <= 0x100 && hi <= 0x100 {
                                    if let Ok(name) = std::str::from_utf8(name_bytes) {
                                        flags.entry(name.to_string()).or_insert(vptr - base);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        a += 8;
    }
    let mut t_lo = b.text_lo.min(img.len() as u64) as usize;
    let t_hi = (b.text_hi.min(img.len() as u64) as usize).min(img.len());
    let pat = [
        0x48, 0x8B, 0x05, 0, 0, 0, 0, 0x48, 0x89, 0x05, 0, 0, 0, 0, 0x48, 0x8D, 0x05, 0, 0, 0,
        0, 0x48, 0x89, 0x05, 0, 0, 0, 0, 0xC3,
    ];
    while t_lo + pat.len() <= t_hi {
        if img[t_lo] != 0x48 {
            t_lo += 1;
            continue;
        }
        let mut match_ok = true;
        for k in [0usize, 1, 2, 7, 8, 9, 14, 15, 16, 21, 22, 23, 28] {
            if img[t_lo + k] != pat[k] {
                match_ok = false;
                break;
            }
        }
        if !match_ok {
            t_lo += 1;
            continue;
        }
        let i = t_lo;
        let d1 = rd32(img, i + 3) as i32 as i64;
        let d2 = rd32(img, i + 10) as i32 as i64;
        let d3 = rd32(img, i + 17) as i32 as i64;
        let d4 = rd32(img, i + 24) as i32 as i64;
        let g1 = (i as i64 + 7 + d1) as u64;
        let g2 = (i as i64 + 14 + d2) as u64;
        let obj = (i as i64 + 21 + d3) as u64;
        let g3 = (i as i64 + 28 + d4) as u64;
        let targets_ok = [g1, g2, g3].iter().all(|&x| x >= d_lo && x < d_hi);
        if targets_ok
            && obj >= d_lo
            && obj + 0x18 <= d_hi
            && obj % 8 == 0
            && img.get(i + 28).copied() == Some(0xC3)
        {
            let nptr = rd64(img, (obj + 8) as usize);
            if nptr >= base + r_lo && nptr < base + r_hi {
                let nr = (nptr - base) as usize;
                let end = (nr + 129).min(r_hi as usize);
                if nr < end {
                    if let Some(nul) = img[nr..end].iter().position(|&c| c == 0) {
                        let name_bytes = &img[nr..nr + nul];
                        if valid_flag_name(name_bytes) {
                            if let Ok(name) = std::str::from_utf8(name_bytes) {
                                flags.entry(name.to_string()).or_insert(obj);
                            }
                        }
                    }
                }
            }
        }
        t_lo += 1;
    }
    let mut out: Vec<(String, u64)> = flags.into_iter().collect();
    out.sort_by(|x, y| x.0.cmp(&y.0));
    out
}

pub(crate) fn hpp_banner(version: &str, detail: &str, elapsed_s: f64) -> String {
    format!(
        "// Oreo Dumper - {} - {} - {:.2}s | {}\n",
        version, detail, elapsed_s, K_HPP_LINK
    )
}

fn write_outputs(
    out_dir: &str,
    names: &[String],
    slots: &[Slot],
    lay_have: &[bool],
    lay_val: &[u64],
    version: &str,
    elapsed_s: f64,
    struct_body: &str,
    enc_ok: usize,
    enc_total: usize,
    fflags: &[(String, u64)],
    img: &[u8],
    exe_path: &Path,
) -> std::io::Result<hyperion::HyperionInfo> {
    fs::create_dir_all(out_dir)?;

    let mut j = String::new();
    j.push_str("[\n");
    let mut first = true;
    let mut resolved = 0usize;
    let mut confirmed = 0usize;
    for i in 0..names.len() {
        if slots[i].rva != 0 {
            resolved += 1;
        }
        if slots[i].confirmed {
            confirmed += 1;
        }
        if !first {
            j.push_str(",\n");
        }
        first = false;
        j.push_str(&format!(
            "  {{\"qual\": \"{}\", \"rva\": {}, \"refs\": {}, \"distinct\": {}, \"confirmed\": {}}}",
            json_escape(&names[i]),
            slots[i].rva,
            slots[i].refs,
            slots[i].distinct,
            if slots[i].confirmed { "true" } else { "false" }
        ));
    }
    let mut lay_resolved = 0usize;
    for i in 0..K_LAY_ROWS.len() {
        if !lay_have[i] {
            continue;
        }
        lay_resolved += 1;
        if !first {
            j.push_str(",\n");
        }
        first = false;
        j.push_str(&format!(
            "  {{\"qual\": \"{}\", \"offset\": {}, \"kind\": \"offset\", \"refs\": 1, \"distinct\": 1, \"confirmed\": true}}",
            json_escape(K_LAY_ROWS[i].qual),
            lay_val[i]
        ));
    }
    j.push_str("\n]\n");
    fs::write(Path::new(out_dir).join("oreo.json"), j)?;

    let mut value_by_qual: HashMap<&str, u64> = HashMap::new();
    for i in 0..names.len() {
        if slots[i].rva != 0 {
            value_by_qual.insert(names[i].as_str(), slots[i].rva);
        }
    }
    for i in 0..K_LAY_ROWS.len() {
        if lay_have[i] {
            value_by_qual.insert(K_LAY_ROWS[i].qual, lay_val[i]);
        }
    }

    fn last_seg(q: &str) -> &str {
        q.rsplit("::").next().unwrap_or(q)
    }
    fn ns_of(q: &str) -> String {
        let s = q.strip_prefix("Oreo::").unwrap_or(q);
        match s.rfind("::") {
            Some(p) => s[..p].to_string(),
            None => String::new(),
        }
    }
    let mut width = 0usize;
    for q in K_HPP_QUALS {
        width = width.max(last_seg(q).len());
    }
    for a in K_HPP_ALIASES {
        width = width.max(a.name.len());
    }

    let mut body = String::new();
    body.push_str("#pragma once\n#include <cstdint>\n#include <windows.h>\n\n");
    body.push_str("namespace Oreo\n{\n");
    body.push_str("    inline const std::uintptr_t ModuleBase = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));\n\n");
    body.push_str("    inline std::uintptr_t Address(std::uintptr_t Rva) noexcept\n    {\n        return ModuleBase + Rva;\n    }\n\n");
    let mut last_ns = String::new();
    let mut have_ns = false;
    let mut ind = String::new();
    let mut written = 0usize;
    let mut alias_written = 0usize;
    for &qual in K_HPP_QUALS {
        let ns = ns_of(qual);
        let member = last_seg(qual);
        if !have_ns || ns != last_ns {
            if have_ns {
                if !last_ns.is_empty() {
                    body.push_str("    }\n");
                }
                body.push('\n');
            }
            if !ns.is_empty() {
                body.push_str(&format!("    namespace {}\n    {{\n", ns));
                ind = "        ".to_string();
            } else {
                ind = "    ".to_string();
            }
            last_ns = ns;
            have_ns = true;
        }
        let v = value_by_qual.get(qual).copied().unwrap_or(0);
        let pad = " ".repeat(width.saturating_sub(member.len()));
        body.push_str(&format!(
            "{}inline constexpr std::uintptr_t {}{} = 0x{:X};\n",
            ind, member, pad, v
        ));
        written += 1;
        for a in K_HPP_ALIASES {
            if a.qual != qual {
                continue;
            }
            let apad = " ".repeat(width.saturating_sub(a.name.len()));
            body.push_str(&format!(
                "{}inline constexpr std::uintptr_t {}{} = {}; // alias\n",
                ind, a.name, apad, member
            ));
            alias_written += 1;
        }
    }
    if have_ns && !last_ns.is_empty() {
        body.push_str("    }\n");
    }
    body.push_str("}\n");
    let banner = hpp_banner(
        version,
        &format!("{} (+{} aliases)", value_by_qual.len(), alias_written),
        elapsed_s,
    );
    let mut h = String::with_capacity(banner.len() + 64 + body.len());
    h.push_str(&banner);
    h.push_str(&body);
    fs::write(Path::new(out_dir).join("offsets.hpp"), h)?;

    let (struct_count, field_count, _enc_count) = struct_stats(struct_body);
    let (enc_body, structs_body) = split_enc_macros(struct_body);
    let enc_banner = hpp_banner(
        version,
        &format!("{}/{} encryptions", enc_ok, enc_total),
        elapsed_s,
    );
    let mut e = String::new();
    e.push_str(&enc_banner);
    e.push_str("#pragma once\n\n");
    e.push_str(&enc_body);
    fs::write(Path::new(out_dir).join("encryptions.hpp"), e)?;
    let struct_banner = hpp_banner(
        version,
        &format!("{} offsets ({} structs)", field_count, struct_count),
        elapsed_s,
    );
    let mut s = String::new();
    s.push_str(&struct_banner);
    s.push('\n');
    s.push_str(&structs_body.replacen(
        "#include <cstddef>\n",
        "#include <cstddef>\n#include \"encryptions.hpp\"\n",
        1,
    ));
    fs::write(Path::new(out_dir).join("structs.hpp"), s)?;

    let mut registry_rva = 0u64;
    for i in 0..names.len() {
        if names[i] == "Oreo::Log::DataBank" && slots[i].rva != 0 {
            registry_rva = slots[i].rva;
            break;
        }
    }
    let mut ff = String::new();
    ff.push_str(&hpp_banner(
        version,
        &format!("{} fflags", fflags.len()),
        elapsed_s,
    ));
    ff.push_str("#pragma once\n#include \"core/roblox/offsets/client.hpp\"\n\n#include <cstdint>\n#include <string>\n\n");
    ff.push_str("namespace FFlagOffsets\n{\n");
    ff.push_str(&format!(
        "inline std::string ClientVersion = \"version-{}\";\n\n",
        version
    ));
    ff.push_str("namespace FFlagList\n{\n");
    ff.push_str(&format!(
        "inline const uintptr_t Pointer = REBASE(0x{:X});\n",
        registry_rva
    ));
    ff.push_str("inline constexpr uintptr_t ToFlag = 0x30;\n");
    ff.push_str("inline constexpr uintptr_t ToValue = 0x20;\n");
    ff.push_str("} // namespace FFlagList\n\n");
    ff.push_str("namespace FFlags\n{\n");
    for (name, rva) in fflags {
        ff.push_str(&format!(
            "inline const uintptr_t {} = REBASE(0x{:x});\n",
            name, rva
        ));
    }
    ff.push_str("} // namespace FFlags\n\n");
    ff.push_str("} // namespace FFlagOffsets\n");
    fs::write(Path::new(out_dir).join("fflags.hpp"), ff)?;

    let mut job_start = 0u64;
    let mut heartbeat_name_offset = 0u64;
    for (i, r) in K_LAY_ROWS.iter().enumerate() {
        if !lay_have[i] {
            continue;
        }
        if r.qual == "Oreo::Layout::Scheduler::JobStart" {
            job_start = lay_val[i];
        } else if r.qual == "Oreo::Layout::Scheduler::JobTypeName" {
            heartbeat_name_offset = lay_val[i];
        }
    }
    let info = hyperion::write_outputs(
        out_dir,
        exe_path,
        img,
        version,
        elapsed_s,
        job_start,
        heartbeat_name_offset,
    )?;

    let _ = (written, resolved, confirmed, lay_resolved, struct_count);
    Ok(info)
}

fn split_enc_macros(body: &str) -> (String, String) {
    let mut enc = String::new();
    let mut rest = String::with_capacity(body.len());
    let mut skip_blank = false;
    for line in body.lines() {
        if line.trim() == "// field encoders" {
            skip_blank = true;
            continue;
        }
        if let Some(define) = line.strip_prefix("#define ") {
            if define
                .split_whitespace()
                .next()
                .is_some_and(|name| name.ends_with("_ENC"))
            {
                enc.push_str(line);
                enc.push('\n');
                skip_blank = true;
                continue;
            }
        }
        if skip_blank && line.trim().is_empty() {
            continue;
        }
        skip_blank = false;
        rest.push_str(line);
        rest.push('\n');
    }
    (enc, rest)
}

fn struct_stats(body: &str) -> (usize, usize, usize) {
    let mut structs = 0usize;
    let mut fields = 0usize;
    let mut encs = 0usize;
    for line in body.lines() {
        if line.starts_with("struct ") && line.ends_with('{') {
            structs += 1;
        }
        if let Some(rest) = line.strip_prefix("#define ") {
            if rest.split_whitespace().next().is_some_and(|n| n.ends_with("_ENC")) {
                encs += 1;
            }
        }
        if let Some(pos) = line.find("// +0x") {
            let decl = line[..pos].trim();
            if decl.is_empty() || decl.starts_with('}') {
                continue;
            }
            if decl == "CommonHeader;" {
                fields += 3;
            } else {
                fields += 1;
            }
        }
    }
    (structs, fields, encs)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(windows)]
fn pause_if_standalone() {
    extern "system" {
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
    }
    let mut pids = [0u32; 4];
    let n = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    if n == 1 {
        print!("\n  {} ", styled("Press Enter to close...", DIM));
        let _ = io::stdout().flush();
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
    }
}

#[cfg(not(windows))]
fn pause_if_standalone() {}

fn usage(prog: &str) {
    eprintln!("oreo_dumper - offline Oreo offset resolver");
    eprintln!();
    eprintln!("usage: {} <decrypted.exe> [outDir]", prog);
    eprintln!();
    eprintln!("  -h, --help    show this help");
    eprintln!();
    eprintln!("with no outDir, writes to <exe folder>\\oreo_out\\<build>\\");
    eprintln!("writes <outDir>\\<build>\\oreo.json, offsets.hpp, encryptions.hpp,");
    eprintln!("       structs.hpp, fflags.hpp, hyperion.hpp, payload.bin");
}

fn print_banner(subtitle: &str) {
    if ansi_enabled() {
        let inner = 68usize;
        let plain = format!("OREO DUMPER  ·  {}", subtitle);
        let pad = inner.saturating_sub(2 + plain.chars().count());
        let bar = "─".repeat(inner);
        println!(
            "  {}{}{}",
            styled("╭", CYAN),
            styled(&bar, DIM),
            styled("╮", CYAN)
        );
        let content = format!(
            "{}  {}  {}",
            styled("OREO DUMPER", BOLD),
            styled("·", CYAN),
            styled(subtitle, DIM)
        );
        println!(
            "  {}  {}{}{}",
            styled("│", CYAN),
            content,
            " ".repeat(pad),
            styled("│", CYAN)
        );
        println!(
            "  {}{}{}",
            styled("╰", CYAN),
            styled(&bar, DIM),
            styled("╯", CYAN)
        );
    } else {
        println!("oreo_dumper  -  {}", subtitle);
    }
}

fn print_header(
    exe_path: &Path,
    out_dir: &str,
    version: &str,
    client_build: &str,
    rva_count: usize,
    lay_count: usize,
) {
    let total = rva_count + lay_count;
    println!();
    print_banner("offline Oreo offset resolver");
    println!(
        "  {} {}",
        styled(&format!("{:<7}", "build"), DIM),
        styled(version, CYAN)
    );
    if !client_build.is_empty() && client_build != "0.0.0.0" && client_build != version {
        println!(
            "  {} {}",
            styled(&format!("{:<7}", "client"), DIM),
            styled(client_build, CYAN)
        );
    }
    println!(
        "  {} {}",
        styled(&format!("{:<7}", "image"), DIM),
        exe_path.display()
    );
    println!(
        "  {} {}",
        styled(&format!("{:<7}", "output"), DIM),
        out_dir
    );
    println!(
        "  {} {} rva + {} layout = {}",
        styled(&format!("{:<7}", "targets"), DIM),
        rva_count,
        lay_count,
        styled(&total.to_string(), BOLD)
    );
}

fn print_hyperion_info(info: &hyperion::HyperionInfo) {
    let label = |s: &str| styled(&format!("{:<14}", s), DIM);
    println!();
    println!("  {}", styled("HYPERION PROFILE", BOLD));
    println!("    {} {}", label("client_build"), info.client_build);
    println!(
        "    {} {} bytes ({})",
        label("payload_size"),
        info.payload_size,
        fmt_bytes(info.payload_size)
    );
    println!("    {} {}", label("payload_sha256"), info.payload_sha256);
    println!("    {} {}", label("source_sha256"), info.source_sha256);
    println!(
        "    {} 0x{:x} entries (exe 0x{:x} + dll 0x{:x})",
        label("unwind_count"),
        info.unwind_count,
        info.exe_unwind_count,
        info.dll_unwind_count
    );
    println!(
        "    {} {} services · {} imports · {} rules · {} fields",
        label("profile"),
        info.services,
        info.imports,
        info.rules,
        info.fields
    );
    println!(
        "    {} {:#x}, {:#x}, {:#x}, {:#x}",
        label("tls_rvas"),
        info.tls[0],
        info.tls[1],
        info.tls[2],
        info.tls[3]
    );
    println!(
        "    {} decrypted 0x{:x} ({}) · dll_shift 0x{:x}",
        label("image"),
        info.decrypted_image_size,
        fmt_bytes(info.decrypted_image_size),
        info.dll_shift
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let prog = args.first().map(String::as_str).unwrap_or("oreo_dumper");
    let mut pos: Vec<&String> = Vec::new();
    for a in args.iter().skip(1) {
        if a == "-h" || a == "--help" {
            usage(prog);
            std::process::exit(0);
        }
        if a.starts_with('-') {
            eprintln!("unknown option: {}", a);
            usage(prog);
            std::process::exit(2);
        }
        pos.push(a);
    }
    if pos.is_empty() {
        usage(prog);
        std::process::exit(2);
    }
    let fail = |msg: &str| -> ! {
        eprintln!("  {} {}", styled("error:", RED), msg);
        pause_if_standalone();
        std::process::exit(1);
    };
    let exe_path = Path::new(pos[0]);
    let wall = Instant::now();
    let stage1_start = wall;
    let img = match load_image(exe_path) {
        Ok(v) => v,
        Err(e) => fail(&e),
    };
    let client_build = hyperion::extract_client_build(&img);
    let version = version_tag(exe_path, &img);
    let profile_dir = profile::default_dir();
    let selected_profile = profile::nearest(&profile_dir, &version, &client_build, img.len() as u64);
    let default_out;
    let base_out = if pos.len() >= 2 {
        pos[1].as_str()
    } else {
        let base = exe_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        default_out = base.join("oreo_out").to_string_lossy().into_owned();
        default_out.as_str()
    };
    let out_dir_owned = Path::new(base_out).join(&version).to_string_lossy().into_owned();
    let out_dir = out_dir_owned.as_str();
    let progress_on = io::stdout().is_terminal();
    const STAGES: usize = 9;

    let rva_total = K_STR_ROWS.len() + K_TABLE_ROWS.len() + K_CHAIN_ROWS.len() + K_PAT_ROWS.len();
    print_header(
        exe_path,
        out_dir,
        &version,
        &client_build,
        rva_total,
        K_LAY_ROWS.len(),
    );

    let st = Stage::begin_at(1, STAGES, "Loading image & parsing PE sections", stage1_start);
    let b = match parse_section_bounds(&img) {
        Some(v) => v,
        None => fail("could not locate a valid .text section in the image"),
    };
    let code_lo = b.text_lo;
    let code_hi = b.text_hi.min(img.len() as u64);
    if b.rdata_lo == 0 || b.rdata_hi <= b.rdata_lo {
        fail("no .rdata section; structural string anchors are unavailable");
    }
    st.done(&format!(
        "{}  .text {:#x}..{:#x}  .rdata {:#x}..{:#x}  .pdata {:#x}..{:#x}",
        fmt_bytes(img.len() as u64),
        code_lo,
        code_hi,
        b.rdata_lo,
        b.rdata_hi,
        b.pdata_lo,
        b.pdata_hi
    ));

    let st = Stage::begin(2, STAGES, "Building function table from .pdata");
    let func_table = if b.pdata_lo != 0 && b.pdata_hi > b.pdata_lo {
        build_function_table(&img, b.pdata_lo, b.pdata_hi, code_lo, code_hi)
    } else {
        Vec::new()
    };
    st.done(&format!("{} entries", func_table.len()));

    let rd_lo = b.rdata_lo as usize;
    let rd_hi = (b.rdata_hi as usize).min(img.len());
    let rdata = img[rd_lo..rd_hi].to_vec();
    let imports = parse_imports(&img);
    let mut d = Dumper {
        img,
        rdata,
        rdata_rva: b.rdata_lo,
        code_lo,
        code_hi,
        func_table,
        imports,
        data_refs: HashMap::new(),
        anchored: HashMap::new(),
        str_cache: HashMap::new(),
    };

    let st = Stage::begin(3, STAGES, "Indexing code -> data references");
    let mut pb = Progress::new(code_hi.saturating_sub(code_lo), progress_on);
    d.build_data_refs(b.rdata_lo, d.img.len() as u64, &mut pb);
    st.done(&format!("{} targets referenced", d.data_refs.len()));

    let st = Stage::begin(4, STAGES, "Indexing anchored string references");
    let mut pb = Progress::new(code_hi.saturating_sub(code_lo), progress_on);
    d.build_anchored(b.rdata_lo, b.rdata_hi, &mut pb);
    st.done(&format!("{} anchors reachable", d.anchored.len()));

    let mut texts: Vec<String> = Vec::new();
    for r in K_STR_ROWS {
        if !r.text.is_empty() {
            texts.push(r.text.to_string());
        }
    }
    for r in K_CHAIN_ROWS {
        if !r.anchor_is_qual && !r.anchor.is_empty() {
            texts.push(r.anchor.to_string());
        }
    }
    let st = Stage::begin(5, STAGES, "Priming string anchors");
    let mut pb = Progress::new(d.rdata.len() as u64, progress_on);
    d.prime_string_rvas(&texts, &mut pb);
    st.done(&format!(
        "{} anchor texts -> {} string copies",
        texts.len(),
        d.str_cache.values().map(|v| v.len()).sum::<usize>()
    ));

    let st = Stage::begin(6, STAGES, "Scanning byte fingerprints");
    let total_len: usize = K_PAT_ROWS.iter().map(|r| r.len as usize).sum::<usize>()
        + K_LAY_ROWS.iter().map(|r| r.pat_len as usize).sum::<usize>();
    let mut mp = MultiPat::with_capacity(total_len, K_PAT_ROWS.len() + K_LAY_ROWS.len());
    for i in 0..K_PAT_ROWS.len() {
        let r = &K_PAT_ROWS[i];
        mp.add(i, &K_PAT_BYTES[r.off as usize..r.off as usize + r.len as usize]);
    }
    for i in 0..K_LAY_ROWS.len() {
        let r = &K_LAY_ROWS[i];
        mp.add(
            K_PAT_ROWS.len() + i,
            &K_LAY_BYTES[r.off as usize..r.off as usize + r.pat_len as usize],
        );
    }
    mp.build();
    let mut pb = Progress::new(d.img.len() as u64, progress_on);
    mp.scan(&d.img, &mut pb);
    let found = mp.first.iter().filter(|&&p| p >= 0).count();
    st.done(&format!(
        "{} fingerprints across {}",
        found,
        fmt_bytes(d.img.len() as u64)
    ));

    let st = Stage::begin(7, STAGES, "Scanning masked signatures");
    let mut pb = Progress::new(d.img.len() as u64, progress_on);
    let mscan = scan_masked(&d, &mut pb);
    let table0 = find_sorted_table(&d.img, b.rdata_lo, b.rdata_hi, code_lo, code_hi, &d.func_table);
    let sem_hits = semantic_candidates(&d, &mscan, &b, table0);
    let sig_r_hits = mscan
        .r_val
        .iter()
        .zip(mscan.r_conf.iter())
        .filter(|(v, c)| v.is_some() && !**c)
        .count();
    let sig_l_hits = mscan
        .l_val
        .iter()
        .zip(mscan.l_conf.iter())
        .filter(|(v, c)| v.is_some() && !**c)
        .count();
    let mut sp = Progress::new(d.img.len() as u64, progress_on);
    let mut struct_res = resolve_structs(&d, &mut sp);
    st.done(&format!(
        "rva recipes {}/{}  layout recipes {}/{}  fields {}/{} (witness {}/{}, {} conflicts)  enc {}/{}",
        sig_r_hits,
        K_SIG_ROWS.len(),
        sig_l_hits,
        K_LAY_SIG_ROWS.len(),
        struct_res.fields_ok,
        struct_res.fields_total,
        struct_res.witness_ok,
        struct_res.witness_total,
        struct_res.witness_conflicts,
        struct_res.enc_ok,
        struct_res.enc_total
    ));

    let st = Stage::begin(8, STAGES, "Resolving targets (waves A-F + chains)");
    let mut names: Vec<String> = Vec::new();
    let mut by_qual: HashMap<String, usize> = HashMap::new();
    for r in K_STR_ROWS {
        by_qual.insert(r.qual.to_string(), names.len());
        names.push(r.qual.to_string());
    }
    for r in K_TABLE_ROWS {
        by_qual.insert(r.qual.to_string(), names.len());
        names.push(r.qual.to_string());
    }
    for r in K_CHAIN_ROWS {
        by_qual.insert(r.qual.to_string(), names.len());
        names.push(r.qual.to_string());
    }
    for r in K_PAT_ROWS {
        by_qual.insert(r.qual.to_string(), names.len());
        names.push(r.qual.to_string());
    }
    let n = names.len();
    let mut slots = vec![Slot::default(); n];

    let a_rows: Vec<(&str, Mode, Option<&str>)> = K_STR_ROWS
        .iter()
        .map(|r| (r.text, r.mode, Some(r.qual)))
        .collect();
    let got = resolve_offsets_qual(&d, &a_rows);
    let mut gate_r_rejected = 0usize;
    let mut wave_a = 0usize;
    for i in 0..K_STR_ROWS.len() {
        let at = by_qual[K_STR_ROWS[i].qual];
        let mut v = if got[i].distinct == 1 { got[i].rva } else { 0 };
        if v != 0 && !valid_target(&d, v) {
            v = 0;
            gate_r_rejected += 1;
        }
        slots[at].rva = v;
        slots[at].refs = got[i].refs;
        slots[at].distinct = got[i].distinct;
        slots[at].confirmed = got[i].confirmed;
        if slots[at].rva != 0 {
            wave_a += 1;
        }
    }
    let table = table0;
    let mut wave_b = 0usize;
    let n_pat = K_PAT_ROWS.len();
    let mut wave_e = 0usize;
    for i in 0..n_pat {
        let r = &K_PAT_ROWS[i];
        let at = by_qual[r.qual];
        if slots[at].rva != 0 || r.len == 0 || d.img.len() <= r.len as usize {
            continue;
        }
        let pos = mp.first[i];
        if pos < 0 {
            continue;
        }
        let t = pos + r.delta as i64;
        if t <= 0 || !valid_target(&d, t as u64) {
            if t > 0 {
                gate_r_rejected += 1;
            }
            continue;
        }
        slots[at].rva = t as u64;
        slots[at].refs = 1;
        slots[at].distinct = 1;
        slots[at].confirmed = false;
        wave_e += 1;
    }

    let mut sig_rtti_ok = 0usize;
    for row in K_RTTI_ROWS {
        let at = match by_qual.get(row.qual) {
            Some(&i) => i,
            None => continue,
        };
        if slots[at].rva != 0 {
            continue;
        }
        if let Some(v) = find_rtti_locator(&d.img, row.name) {
            if valid_target(&d, v) {
                slots[at].rva = v;
                slots[at].refs = 1;
                slots[at].distinct = 1;
                slots[at].confirmed = false;
                sig_rtti_ok += 1;
            } else {
                gate_r_rejected += 1;
            }
        }
    }
    let mut sig_r_ok = 0usize;
    for (ri, val) in mscan.r_val.iter().enumerate() {
        if mscan.r_conf[ri] {
            continue;
        }
        let v = match *val {
            Some(v) if v > 0 && (v as usize) < d.img.len() => v,
            _ => continue,
        };
        let row = &K_SIG_ROWS[ri];
        let at = match by_qual.get(row.qual) {
            Some(&i) => i,
            None => continue,
        };
        if slots[at].rva != 0 {
            continue;
        }
        if !valid_target(&d, v) {
            gate_r_rejected += 1;
            continue;
        }
        slots[at].rva = v;
        slots[at].refs = 1;
        slots[at].distinct = 1;
        slots[at].confirmed = false;
        sig_r_ok += 1;
    }
    if let Some((table_start, table_count)) = table {
        let mut deltas: Vec<i64> = vec![0];
        for r in K_TABLE_ROWS {
            let at = match by_qual.get(r.qual) {
                Some(&i) => i,
                None => continue,
            };
            if slots[at].rva == 0 {
                continue;
            }
            if let Some(ai) = table_find_index(&d.img, table_start, table_count, slots[at].rva) {
                let dl = ai as i64 - r.index as i64;
                if !deltas.contains(&dl) {
                    deltas.push(dl);
                }
            }
        }
        for r in K_TABLE_ROWS {
            let at = match by_qual.get(r.qual) {
                Some(&i) => i,
                None => continue,
            };
            if slots[at].rva != 0 || r.index as usize >= table_count {
                continue;
            }
            let v = match table_resolve_candidate(
                &d,
                r.qual,
                table_start,
                table_count,
                r.index as usize,
                &deltas,
            ) {
                Some(x) => x,
                None => {
                    if let Some(x) = table_entry_rva(&d.img, table_start, r.index as usize) {
                        if x >= code_lo && x < code_hi {
                            x
                        } else {
                            continue;
                        }
                    } else {
                        continue;
                    }
                }
            };
            if !valid_target(&d, v) {
                gate_r_rejected += 1;
                continue;
            }
            slots[at].rva = v;
            slots[at].refs = 1;
            slots[at].distinct = 1;
            slots[at].confirmed = false;
            wave_b += 1;
        }
    }
    let n_lay = K_LAY_ROWS.len();
    let mut lay_val = vec![0u64; n_lay];
    let mut lay_have = vec![false; n_lay];
    let mut lay_strong = vec![false; n_lay];
    let mut lay_votes: Vec<HashMap<u64, u32>> = vec![HashMap::new(); n_lay];
    let mut lay_rejected = 0usize;
    for i in 0..n_lay {
        let r = &K_LAY_ROWS[i];
        if r.pat_len == 0 || d.img.len() <= r.pat_len as usize {
            continue;
        }
        let at = mp.first[n_pat + i];
        if at < 0 {
            continue;
        }
        let mut cand: Option<u64> = None;
        if r.kind == 2 {
            let t = at + r.delta as i64;
            if t > 0 && (t as usize) < d.img.len() {
                cand = Some(t as u64);
            }
        } else {
            let ins_rva = at + r.delta as i64;
            if ins_rva > 0 && (ins_rva as usize) < d.img.len() {
                if let Some(ins) = decode_at(&d.img, ins_rva as u64) {
                    for k in 0..ins.op_count() {
                        if r.kind == 0
                            && ins.op_kind(k) == OpKind::Memory
                            && ins.memory_base() != Register::RIP
                        {
                            cand = Some(ins.memory_displacement64());
                            break;
                        }
                        if r.kind == 1 {
                            if let Ok(v) = ins.try_immediate(k) {
                                cand = Some(v);
                                break;
                            }
                        }
                    }
                }
            }
        }
        if let Some(v) = cand {
            if lay_sane(r, v, d.img.len() as u64) {
                lay_val[i] = v;
                lay_have[i] = true;
                lay_strong[i] = true;
                *lay_votes[i].entry(v).or_insert(0) += 2;
            } else {
                lay_rejected += 1;
            }
        }
    }
    let mut lay_idx: HashMap<&str, usize> = HashMap::new();
    for (i, r) in K_LAY_ROWS.iter().enumerate() {
        lay_idx.insert(r.qual, i);
    }
    let mut sig_l_ok = 0usize;
    for (li, val) in mscan.l_val.iter().enumerate() {
        if mscan.l_conf[li] {
            continue;
        }
        let v = match *val {
            Some(v) => v,
            None => continue,
        };
        let row = &K_LAY_SIG_ROWS[li];
        let idx = match lay_idx.get(row.qual) {
            Some(&i) => i,
            None => continue,
        };
        let lrow = &K_LAY_ROWS[idx];
        if !lay_sane(lrow, v, d.img.len() as u64) {
            lay_rejected += 1;
            continue;
        }
        *lay_votes[idx].entry(v).or_insert(0) += 2;
        if !lay_have[idx] {
            lay_val[idx] = v;
            lay_have[idx] = true;
            lay_strong[idx] = true;
            sig_l_ok += 1;
        }
    }
    for h in &sem_hits {
        if h.is_r {
            continue;
        }
        if let Some(&idx) = lay_idx.get(h.qual) {
            let row = &K_LAY_ROWS[idx];
            if !lay_sane(row, h.value, d.img.len() as u64) {
                lay_rejected += 1;
                continue;
            }
            let weight = if semantic_lay_strong(h) { 2 } else { 1 };
            *lay_votes[idx].entry(h.value).or_insert(0) += weight;
            if !lay_have[idx] && weight >= 2 {
                lay_val[idx] = h.value;
                lay_have[idx] = true;
                lay_strong[idx] = true;
            }
        }
    }
    let mut profile_l = 0usize;
    let mut lay_profile_val: Vec<Option<u64>> = vec![None; n_lay];
    if let Some((p, _)) = &selected_profile {
        for (q, v) in &p.lay {
            if let Some(&idx) = lay_idx.get(q.as_str()) {
                let row = &K_LAY_ROWS[idx];
                if lay_sane(row, *v, d.img.len() as u64) {
                    *lay_votes[idx].entry(*v).or_insert(0) += 1;
                    lay_profile_val[idx] = Some(*v);
                } else {
                    lay_rejected += 1;
                }
            }
        }
    }
    for i in 0..n_lay {
        let row = &K_LAY_ROWS[i];
        if lay_have[i] && !lay_sane(row, lay_val[i], d.img.len() as u64) {
            lay_have[i] = false;
            lay_strong[i] = false;
            lay_rejected += 1;
        }
        if lay_have[i] && !lay_strong[i] {
            let weight = lay_votes[i].get(&lay_val[i]).copied().unwrap_or(0);
            if weight < 2 {
                lay_have[i] = false;
                lay_rejected += 1;
            }
        }
        if lay_have[i] && lay_profile_val[i] == Some(lay_val[i]) && !lay_strong[i] {
            profile_l += 1;
        }
        if !lay_have[i] {
            let mut best: Option<(u64, u32)> = None;
            for (&v, &w) in &lay_votes[i] {
                if w >= 2 && best.map(|(_, bw)| w > bw).unwrap_or(true) {
                    best = Some((v, w));
                }
            }
            if let Some((v, _)) = best {
                lay_val[i] = v;
                lay_have[i] = true;
                lay_strong[i] = true;
                if lay_profile_val[i] == Some(v) {
                    profile_l += 1;
                }
            } else if !lay_votes[i].is_empty() {
                lay_rejected += 1;
            }
        }
    }
    let lay_ok = lay_have.iter().filter(|&&h| h).count();

    let mut text_fn: HashMap<&str, u64> = HashMap::new();
    let mut cd_texts: Vec<&str> = Vec::new();
    for r in K_CHAIN_ROWS {
        if !r.anchor_is_qual && !text_fn.contains_key(r.anchor) {
            text_fn.insert(r.anchor, 0);
            cd_texts.push(r.anchor);
        }
    }
    let cd_rows: Vec<(&str, Mode)> = cd_texts.iter().map(|&t| (t, Mode::Enclosing)).collect();
    let got = resolve_offsets(&d, &cd_rows);
    for i in 0..cd_texts.len() {
        text_fn.insert(cd_texts[i], got[i].rva);
    }
    for _pass in 0..64 {
        let mut changed = false;
        for r in K_CHAIN_ROWS {
            let at = by_qual[r.qual];
            if slots[at].rva != 0 {
                continue;
            }
            let fn_rva = if r.anchor_is_qual {
                match by_qual.get(r.anchor) {
                    Some(&idx) if slots[idx].rva != 0 => slots[idx].rva,
                    _ => continue,
                }
            } else {
                match text_fn.get(r.anchor) {
                    Some(&v) if v != 0 => v,
                    _ => continue,
                }
            };
            let mut target = walk_path(&d, fn_rva, r);
            if target != 0 && r.count > 0 {
                let last = &K_CHAIN_STEPS[r.first as usize + r.count as usize - 1];
                if last.kind == ChainKind::Call
                    && (target < d.code_lo || target >= d.code_hi)
                {
                    target = 0;
                }
            }
            if target == 0 {
                target = walk_chain_graph(&d, fn_rva, r, &names, &slots);
            }
            if target == 0 {
                continue;
            }
            if !valid_target(&d, target) {
                gate_r_rejected += 1;
                continue;
            }
            slots[at].rva = target;
            slots[at].refs = 1;
            slots[at].distinct = 1;
            slots[at].confirmed = false;
            changed = true;
        }
        if !changed {
            break;
        }
    }
    for h in &sem_hits {
        if !h.is_r {
            continue;
        }
        if let Some(&at) = by_qual.get(h.qual) {
            if slots[at].rva == 0 {
                if !semantic_rva_ok(&d, h) {
                    gate_r_rejected += 1;
                    continue;
                }
                slots[at].rva = h.value;
                slots[at].refs = 1;
                slots[at].distinct = 1;
                slots[at].confirmed = false;
            }
        }
    }
    for r in K_PAT_ROWS {
        if r.qual != "Oreo::Instance::NameTablePtr" {
            continue;
        }
        let at = by_qual[r.qual];
        if slots[at].rva != 0 {
            continue;
        }
        let intern_at = match by_qual.get("Oreo::Instance::InternName") {
            Some(&x) => x,
            None => continue,
        };
        let intern_rva = slots[intern_at].rva;
        if intern_rva == 0 {
            continue;
        }
        if let Some(g) = find_name_table_ptr_fallback(&d, intern_rva) {
            if valid_target(&d, g) {
                slots[at].rva = g;
                slots[at].refs = 1;
                slots[at].distinct = 1;
                slots[at].confirmed = false;
                wave_e += 1;
            } else {
                gate_r_rejected += 1;
            }
        }
    }
    let mut profile_r = 0usize;
    if let Some((p, _)) = &selected_profile {
        for (q, v) in &p.rva {
            if let Some(&at) = by_qual.get(q.as_str()) {
                if slots[at].rva == 0 {
                    if profile_valid_rva(&d, *v) {
                        slots[at].rva = *v;
                        slots[at].refs = 1;
                        slots[at].distinct = 1;
                        slots[at].confirmed = false;
                        profile_r += 1;
                    } else {
                        gate_r_rejected += 1;
                    }
                }
            }
        }
    }
    debug_enc_semantics(&d, &names, &slots);
    let mut rva_starts = 0usize;
    let mut rva_entries = 0usize;
    let mut rva_interior = 0usize;
    let mut rva_unlisted = 0usize;
    let mut rva_data = 0usize;
    for s in slots.iter_mut() {
        if s.rva == 0 {
            continue;
        }
        match classify_rva(&d, s.rva) {
            RvaClass::PdataStart => rva_starts += 1,
            RvaClass::FunctionEntry => rva_entries += 1,
            RvaClass::PdataInterior => rva_interior += 1,
            RvaClass::CodeUnlisted => rva_unlisted += 1,
            RvaClass::Data => rva_data += 1,
            RvaClass::Invalid => {
                s.rva = 0;
                gate_r_rejected += 1;
            }
        }
    }
    let mut chain_ok = 0usize;
    for r in K_CHAIN_ROWS {
        if slots[by_qual[r.qual]].rva != 0 {
            chain_ok += 1;
        }
    }
    let sem_enc = resolve_enc_semantic(&d, &names, &slots);
    let mut merged_enc = struct_res.enc_by_tok.clone();
    for (i, m) in sem_enc.iter().enumerate() {
        if m.is_some() && i < merged_enc.len() {
            merged_enc[i] = *m;
        }
    }
    if std::env::var_os("OREO_ENC_DEBUG").is_some() {
        let rows: Vec<String> = K_ENC_ROWS
            .iter()
            .map(|r| {
                format!(
                    "{}={}",
                    r.name,
                    merged_enc.get(r.tok as usize).copied().flatten().unwrap_or(0)
                )
            })
            .collect();
        println!("  enc-debug semantic {}", rows.join(" "));
    }
    let (body, fsub, esub) = substitute_structs(&struct_res.locals, &merged_enc);
    struct_res.body = body;
    struct_res.enc_by_tok = merged_enc;
    struct_res.fields_ok = fsub;
    struct_res.enc_ok = esub;
    let cur_profile = profile::Profile {
        build: version.clone(),
        client_build: client_build.clone(),
        image_len: d.img.len() as u64,
        code_lo,
        code_hi,
        rva: names
            .iter()
            .enumerate()
            .filter_map(|(i, q)| {
                if slots[i].rva != 0 {
                    Some((q.clone(), slots[i].rva))
                } else {
                    None
                }
            })
            .collect(),
        lay: K_LAY_ROWS
            .iter()
            .enumerate()
            .filter_map(|(i, r)| {
                if lay_have[i] {
                    Some((r.qual.to_string(), lay_val[i]))
                } else {
                    None
                }
            })
            .collect(),
    };
    let saved_profile = cur_profile.save(&profile_dir).ok();
    let gate_note = format!(
        "  gate rva {} (pdata {} entry {} interior {} unlisted {} data {}, rejected {}) lay rejected {}",
        rva_starts + rva_entries + rva_interior + rva_unlisted + rva_data,
        rva_starts,
        rva_entries,
        rva_interior,
        rva_unlisted,
        rva_data,
        gate_r_rejected,
        lay_rejected
    );
    let profile_note = match (&selected_profile, &saved_profile) {
        (Some((p, exact)), Some(path)) => format!(
            "  profile {} {} (used r/l {}/{}, saved {})",
            if *exact { "exact" } else { "nearest" },
            p.build,
            profile_r,
            profile_l,
            path.file_name().and_then(|s| s.to_str()).unwrap_or("profile")
        ),
        (Some((p, exact)), None) => format!(
            "  profile {} {} (used r/l {}/{})",
            if *exact { "exact" } else { "nearest" },
            p.build,
            profile_r,
            profile_l
        ),
        (None, Some(path)) => format!(
            "  profile new (saved {})",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("profile")
        ),
        (None, None) => "  profile none".to_string(),
    };
    st.done(&format!(
        "strings {}/{}  table {}/{}  pattern {}/{}  rtti {}  sig-rva {}  chain {}/{}  sig-lay {}  layouts {}/{}{}{}",
        wave_a,
        K_STR_ROWS.len(),
        wave_b,
        K_TABLE_ROWS.len(),
        wave_e,
        K_PAT_ROWS.len(),
        sig_rtti_ok,
        sig_r_ok,
        chain_ok,
        K_CHAIN_ROWS.len(),
        sig_l_ok,
        lay_ok,
        K_LAY_ROWS.len(),
        gate_note,
        profile_note
    ));

    let fflags = scan_fflags(&d.img, &b);
    let st = Stage::begin(9, STAGES, "Writing outputs");
    let elapsed_s = wall.elapsed().as_secs_f64();
    let ext_dump = std::env::var_os("OREO_EXT_DUMP").map(std::path::PathBuf::from);
    let mut fake_datamodel = 0u64;
    for i in 0..names.len() {
        if names[i] == "Oreo::Engine::FakeDatamodel" && slots[i].rva != 0 {
            fake_datamodel = slots[i].rva;
        }
    }
    let ext = external::derive(&external::ExtCtx {
        img: &d.img,
        base: pe_image_base(&d.img),
        text_lo: code_lo,
        text_hi: code_hi,
        rdata_lo: b.rdata_lo,
        rdata_hi: b.rdata_hi,
        data_lo: b.data_lo,
        data_hi: b.data_hi,
        funcs: &d.func_table,
        data_refs: &d.data_refs,
        fake_datamodel,
        debug: std::env::var_os("OREO_EXT_DEBUG").is_some(),
        dump: ext_dump.as_deref(),
    });
    let hyperion_info = match write_outputs(
        out_dir,
        &names,
        &slots,
        &lay_have,
        &lay_val,
        &version,
        elapsed_s,
        &struct_res.body,
        struct_res.enc_ok,
        struct_res.enc_total,
        &fflags,
        &d.img,
        exe_path,
    ) {
        Ok(v) => v,
        Err(e) => fail(&format!("cannot write outputs: {}", e)),
    };
    if let Err(e) = external::write_file(
        &Path::new(out_dir).join("external.hpp"),
        &ext,
        &version,
        elapsed_s,
    ) {
        fail(&format!("cannot write external.hpp: {}", e));
    }
    let (struct_count, field_count, _enc_count) = struct_stats(&struct_res.body);
    let mut done_line = format!(
        "oreo.json ({}) + offsets.hpp ({}) + encryptions.hpp ({}/{} enc) + structs.hpp ({} structs, {} offsets) + external.hpp ({} classes, {} offsets) + fflags.hpp ({}) + hyperion.hpp ({} services, {} imports) + payload.bin ({})",
        names.len() + lay_ok,
        K_HPP_QUALS.len(),
        struct_res.enc_ok,
        struct_res.enc_total,
        struct_count,
        field_count,
        ext.classes.len(),
        ext.total,
        fflags.len(),
        hyperion_info.services,
        hyperion_info.imports,
        fmt_bytes(hyperion_info.payload_size),
    );
    done_line.push_str(&format!(" -> {}", out_dir));
    st.done(&done_line);
    print_hyperion_info(&hyperion_info);

    let mut resolved = 0usize;
    let mut confirmed = 0usize;
    for s in &slots {
        if s.rva != 0 {
            resolved += 1;
        }
        if s.confirmed {
            confirmed += 1;
        }
    }
    let elapsed_total = wall.elapsed().as_secs_f64();
    let total_ok = resolved + lay_ok;
    let total_all = names.len() + K_LAY_ROWS.len();
    println!();
    println!("  {}", styled(&"─".repeat(68), DIM));
    println!(
        "  {} {} {}",
        styled("✓", GREEN),
        styled("COMPLETED", GREEN),
        styled(&format!("in {:.2}s", elapsed_total), DIM)
    );
    println!(
        "    {} {} resolved  {}  {} confirmed",
        styled(&format!("{:<7}", "rva"), DIM),
        styled(
            &format!("{}/{}", resolved, names.len()),
            ratio_style(resolved, names.len())
        ),
        styled("·", DIM),
        confirmed
    );
    println!(
        "    {} {} resolved",
        styled(&format!("{:<7}", "layouts"), DIM),
        styled(
            &format!("{}/{}", lay_ok, K_LAY_ROWS.len()),
            ratio_style(lay_ok, K_LAY_ROWS.len())
        )
    );
    println!(
        "    {} {}",
        styled(&format!("{:<7}", "total"), DIM),
        styled(
            &format!("{}/{}", total_ok, total_all),
            ratio_style(total_ok, total_all)
        )
    );
    println!(
        "    {} {}",
        styled(&format!("{:<7}", "output"), DIM),
        out_dir
    );
    pause_if_standalone();
}
