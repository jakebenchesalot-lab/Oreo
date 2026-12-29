//! Static derivation of per-class external property offsets.
//!
//! Classes are described by descriptor templates in `.rdata`. Each template
//! points at an array of `.data` property-descriptor slots. The static
//! initializer for a slot builds a GetSet object (vtable, getter, setter);
//! the vtable thunk adds the per-class base offset `K` before dispatching to
//! the getter, and the getter reads the member at `[this + disp]`. The
//! external offset is simply `K + disp`.

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

#[derive(Default)]
pub struct ExternalHeader {
    pub classes: BTreeMap<String, Vec<(String, u64)>>,
    pub total: usize,
    pub stats: ExtStats,
}

#[derive(Default, Debug)]
pub struct ExtStats {
    pub templates: usize,
    pub slots: usize,
    pub init_found: usize,
    pub getset_found: usize,
    pub name_found: usize,
    pub k_found: usize,
    pub getter_found: usize,
    pub getter_simple: usize,
    pub style_b: usize,
    pub pair_names: usize,
    pub enum_skipped: usize,
    pub k_inferred: usize,
}

pub struct ExtCtx<'a> {
    pub img: &'a [u8],
    pub base: u64,
    pub text_lo: u64,
    pub text_hi: u64,
    pub rdata_lo: u64,
    pub rdata_hi: u64,
    pub data_lo: u64,
    pub data_hi: u64,
    pub funcs: &'a [(u64, u64)],
    pub data_refs: &'a HashMap<u64, Vec<u64>>,
    pub fake_datamodel: u64,
    pub debug: bool,
    pub dump: Option<&'a std::path::Path>,
}

fn rd64(img: &[u8], off: usize) -> u64 {
    if off + 8 <= img.len() {
        u64::from_le_bytes([
            img[off],
            img[off + 1],
            img[off + 2],
            img[off + 3],
            img[off + 4],
            img[off + 5],
            img[off + 6],
            img[off + 7],
        ])
    } else {
        0
    }
}

fn decode_seq(img: &[u8], start: u64, max_bytes: usize, max_insns: usize) -> Vec<Instruction> {
    let off = match usize::try_from(start) {
        Ok(v) if v < img.len() => v,
        _ => return Vec::new(),
    };
    let end = (off + max_bytes).min(img.len());
    let mut dec = Decoder::with_ip(64, &img[off..end], start, DecoderOptions::NONE);
    let mut out = Vec::with_capacity(32);
    while dec.can_decode() && out.len() < max_insns {
        let ins = dec.decode();
        if ins.is_invalid() {
            break;
        }
        out.push(ins);
    }
    out
}

#[inline]
fn decode_one(img: &[u8], rva: u64) -> Option<Instruction> {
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

fn func_of(funcs: &[(u64, u64)], rva: u64) -> Option<(u64, u64)> {
    if funcs.is_empty() {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = funcs.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        if funcs[mid].0 <= rva {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        return None;
    }
    let (b, e) = funcs[lo - 1];
    if rva >= b && rva < e {
        Some((b, e))
    } else {
        None
    }
}

fn func_end(funcs: &[(u64, u64)], start: u64) -> u64 {
    match funcs.binary_search_by_key(&start, |x| x.0) {
        Ok(i) => funcs[i].1,
        Err(i) => {
            if i > 0 {
                funcs[i - 1].1
            } else {
                start + 0x800
            }
        }
    }
}

fn ident_name(img: &[u8], rva: u64, max_len: usize) -> Option<String> {
    let off = usize::try_from(rva).ok()?;
    if off >= img.len() {
        return None;
    }
    let limit = (off + max_len).min(img.len());
    let bytes = &img[off..limit];
    let nul = bytes.iter().position(|&c| c == 0)?;
    if nul == 0 {
        return None;
    }
    let s = &bytes[..nul];
    let c0 = s[0];
    if !(c0.is_ascii_alphabetic() || c0 == b'_') {
        return None;
    }
    if !s.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_') {
        return None;
    }
    std::str::from_utf8(s).ok().map(|x| x.to_string())
}

fn any_name(img: &[u8], rva: u64, max_len: usize) -> Option<String> {
    let off = usize::try_from(rva).ok()?;
    if off >= img.len() {
        return None;
    }
    let limit = (off + max_len).min(img.len());
    let bytes = &img[off..limit];
    let nul = bytes.iter().position(|&c| c == 0)?;
    let s = &bytes[..nul];
    if s.is_empty() {
        return Some(String::new());
    }
    let c0 = s[0];
    if !(c0.is_ascii_alphabetic() || c0 == b'_') {
        return None;
    }
    if !s.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_') {
        return None;
    }
    std::str::from_utf8(s).ok().map(|x| x.to_string())
}

struct Template {
    name: String,
    slots: Vec<u64>,
}

fn scan_templates(ctx: &ExtCtx) -> Vec<Template> {
    let img = ctx.img;
    let mut out: Vec<Template> = Vec::new();
    let lo = ctx.rdata_lo as usize;
    let hi = (ctx.rdata_hi as usize).min(img.len());
    if hi <= lo + 0x60 {
        return out;
    }
    let mut off = lo;
    while off + 0x60 <= hi {
        let name_ptr = rd64(img, off + 0x18);
        if name_ptr >= ctx.base {
            let name_rva = name_ptr - ctx.base;
            let nlen = rd64(img, off + 0x20) as usize;
            if nlen >= 1 && nlen <= 64 && name_rva >= ctx.rdata_lo && name_rva < ctx.rdata_hi {
                if let Some(name) = ident_name(img, name_rva, nlen + 1) {
                    if name.len() == nlen {
                        let props_ptr = rd64(img, off + 0x50);
                        let cnt = rd64(img, off + 0x58) as usize;
                        if cnt >= 1 && cnt <= 256 && props_ptr >= ctx.base {
                            let props_rva = props_ptr - ctx.base;
                            if props_rva >= ctx.rdata_lo && props_rva < ctx.rdata_hi {
                                let bytes_ok = props_rva + (cnt * 8) as u64 <= ctx.rdata_hi;
                                if bytes_ok {
                                    let mut slots = Vec::with_capacity(cnt);
                                    let mut ok = true;
                                    for i in 0..cnt {
                                        let v = rd64(img, (props_rva as usize) + i * 8);
                                        if v < ctx.base {
                                            ok = false;
                                            break;
                                        }
                                        let r = v - ctx.base;
                                        if r < ctx.data_lo || r >= ctx.data_hi {
                                            ok = false;
                                            break;
                                        }
                                        slots.push(r);
                                    }
                                    if ok {
                                        out.push(Template { name, slots });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        off += 8;
    }
    out
}

fn scan_prop_pairs(ctx: &ExtCtx, templates: &[Template]) -> HashMap<String, Vec<String>> {
    let img = ctx.img;
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    let lo = ctx.rdata_lo as usize;
    let hi = (ctx.rdata_hi as usize).min(img.len());
    if hi <= lo + 16 {
        return out;
    }
    let text_lo = ctx.text_lo;
    let text_hi = ctx.text_hi;
    let _ = (text_lo, text_hi);
    let wanted: HashSet<&str> = templates.iter().map(|t| t.name.as_str()).collect();
    let mut candidates: HashMap<String, Vec<Vec<String>>> = HashMap::new();
    let mut off = lo;
    let mut runs_seen = 0usize;
    while off + 16 <= hi {
        let p0 = rd64(img, off);
        let p1 = rd64(img, off + 8);
        let a = if p0 >= ctx.base {
            p0.checked_sub(ctx.base)
                .filter(|&r| r >= ctx.rdata_lo && r < ctx.rdata_hi)
                .and_then(|r| any_name(img, r, 80))
        } else {
            None
        };
        let b = if p1 >= ctx.base {
            p1.checked_sub(ctx.base)
                .filter(|&r| r >= ctx.rdata_lo && r < ctx.rdata_hi)
                .and_then(|r| any_name(img, r, 80))
        } else {
            None
        };
        if a.is_none() || b.is_none() {
            off += 8;
            continue;
        }
        let a = a.unwrap();
        if !wanted.contains(a.as_str()) {
            off += 8;
            continue;
        }
        let mut run: Vec<(String, String)> = Vec::new();
        let mut p = off;
        while p + 16 <= hi {
            let q0 = rd64(img, p);
            let q1 = rd64(img, p + 8);
            let sa = q0.checked_sub(ctx.base).and_then(|r| any_name(img, r, 80));
            let sb = q1.checked_sub(ctx.base).and_then(|r| any_name(img, r, 80));
            match (sa, sb) {
                (Some(x), Some(y)) => {
                    run.push((x, y));
                    p += 16;
                }
                _ => break,
            }
        }
        if run.len() >= 2 {
            runs_seen += 1;
            let mut byclass: HashMap<String, Vec<String>> = HashMap::new();
            for (cls, prop) in run {
                if wanted.contains(cls.as_str()) {
                    byclass.entry(cls).or_default().push(prop);
                }
            }
            for (cls, names) in byclass {
                candidates.entry(cls).or_default().push(names);
            }
        }
        if p > off {
            off = ((p + 15) / 16) * 16;
        } else {
            off += 8;
        }
        let _ = runs_seen;
    }
    for t in templates {
        if let Some(cands) = candidates.get(&t.name) {
            if let Some(best) = cands.iter().max_by_key(|v| v.len()) {
                if !best.is_empty() {
                    out.insert(t.name.clone(), best.clone());
                }
            }
        }
    }
    if ctx.debug {
        eprintln!(
            "[ext] pairs: runs={} candidates={} out={}",
            runs_seen,
            candidates.len(),
            out.len()
        );
    }
    out
}

struct InitInfo {
    vtable: u64,
    getter: u64,
    setter: u64,
    accessors: Vec<(u64, u64)>,
    name: Option<String>,
    is_enum: bool,
    style_b: bool,
}

fn detect_enum_flag(insns: &[Instruction], ctx: &ExtCtx) -> bool {
    for (idx, ins) in insns.iter().enumerate() {
        if ins.mnemonic() != Mnemonic::Call {
            continue;
        }
        let mut flag: Option<u8> = None;
        let mut has_name = false;
        let start = idx.saturating_sub(40);
        for j in (start..idx).rev() {
            let p = &insns[j];
            if p.mnemonic() == Mnemonic::Call {
                break;
            }
            if p.mnemonic() == Mnemonic::Mov
                && p.op_count() == 2
                && p.op0_kind() == OpKind::Memory
                && p.op1_kind() == OpKind::Immediate8
            {
                if p.memory_base() == Register::RSP && p.memory_displacement64() == 0x40 {
                    flag = Some(p.immediate8());
                }
            }
            if p.mnemonic() == Mnemonic::Lea
                && p.op_count() == 2
                && p.op0_kind() == OpKind::Register
                && p.op0_register() == Register::R9
                && p.op1_kind() == OpKind::Memory
                && p.memory_base() == Register::RIP
            {
                let t = p.ip_rel_memory_address();
                if ident_name(ctx.img, t, 80).is_some() {
                    has_name = true;
                }
            }
        }
        if has_name {
            if let Some(f) = flag {
                return f != 0;
            }
        }
    }
    false
}

fn stack_arg_name(insns: &[Instruction], start: usize, idx: usize, ctx: &ExtCtx) -> Option<String> {
    let mut need_reg: Option<Register> = None;
    for j in (start..idx).rev() {
        let p = &insns[j];
        if p.mnemonic() == Mnemonic::Call {
            break;
        }
        if p.mnemonic() == Mnemonic::Mov
            && p.op_count() == 2
            && p.op0_kind() == OpKind::Memory
            && p.memory_base() == Register::RSP
            && p.memory_displacement64() == 0x20
            && p.op1_kind() == OpKind::Register
        {
            need_reg = norm_reg(p.op1_register());
        }
        if let Some(nr) = need_reg {
            if p.mnemonic() == Mnemonic::Lea
                && p.op_count() == 2
                && p.op0_kind() == OpKind::Register
                && norm_reg(p.op0_register()) == Some(nr)
                && p.op1_kind() == OpKind::Memory
                && p.memory_base() == Register::RIP
            {
                let t = p.ip_rel_memory_address();
                if t >= ctx.rdata_lo && t < ctx.rdata_hi {
                    if let Some(s) = ident_name(ctx.img, t, 80) {
                        return Some(s);
                    }
                }
            }
        }
    }
    None
}

fn find_init_info(insns: &[Instruction], ctx: &ExtCtx) -> Option<InitInfo> {
    let mut last_lea: HashMap<Register, (u64, usize)> = HashMap::new();
    let mut vals: HashMap<(Register, u32), (u64, usize)> = HashMap::new();
    let mut triples: Vec<(u64, u64, u64)> = Vec::new();
    for (idx, ins) in insns.iter().enumerate() {
        let mn = ins.mnemonic();
        if mn == Mnemonic::Lea && ins.op_count() == 2 && ins.op0_kind() == OpKind::Register {
            if ins.op1_kind() == OpKind::Memory && ins.memory_base() == Register::RIP {
                let dst = ins.op0_register();
                let target = ins.ip_rel_memory_address();
                last_lea.insert(dst, (target, idx));
            }
            continue;
        }
        if mn == Mnemonic::Mov
            && ins.op_count() == 2
            && ins.op0_kind() == OpKind::Memory
            && ins.op1_kind() == OpKind::Register
        {
            let base = ins.memory_base();
            if base == Register::RIP
                || base == Register::None
                || base == Register::RSP
                || base == Register::RBP
            {
                continue;
            }
            if ins.memory_index() != Register::None {
                continue;
            }
            let disp = ins.memory_displacement64();
            if disp == 0 || disp == 8 || disp == 0x10 {
                let src = ins.op1_register();
                if let Some(&(tgt, li)) = last_lea.get(&src) {
                    if idx <= li + 4 {
                        if disp == 0 {
                            vals.remove(&(base, 0));
                            vals.remove(&(base, 8));
                            vals.remove(&(base, 0x10));
                        }
                        let key = (base, disp as u32);
                        vals.insert(key, (tgt, idx));
                        if disp == 0x10 {
                            if let (Some(v0), Some(v8), Some(v10)) = (
                                vals.get(&(base, 0)),
                                vals.get(&(base, 8)),
                                vals.get(&(base, 0x10)),
                            ) {
                                triples.push((v0.0, v8.0, v10.0));
                            }
                        }
                    }
                }
            }
        }
    }
    let (vtable, getter, third) = *triples.first()?;

    let mut name_override: Option<String> = None;
    let mut setter = third;
    if third >= ctx.rdata_lo && third < ctx.rdata_hi {
        if let Some(s) = ident_name(ctx.img, third, 80) {
            name_override = Some(s);
            setter = 0;
        }
    }
    let mut accessors: Vec<(u64, u64)> = Vec::new();
    accessors.push((getter, setter));
    for &(_, g, t) in triples.iter().skip(1) {
        let s = if t >= ctx.rdata_lo
            && t < ctx.rdata_hi
            && ident_name(ctx.img, t, 80).is_some()
        {
            0
        } else {
            t
        };
        accessors.push((g, s));
    }

    let mut name: Option<String> = name_override;
    if name.is_none() {
        for (idx, ins) in insns.iter().enumerate() {
            if ins.mnemonic() != Mnemonic::Call {
                continue;
            }
            let target = ins.near_branch_target();
            if target < ctx.text_lo || target >= ctx.text_hi {
                continue;
            }
            let start = idx.saturating_sub(24);
            let mut had_r9 = false;
            let mut found_r9: Option<String> = None;
            for back in (start..idx).rev() {
                let p = &insns[back];
                if p.mnemonic() == Mnemonic::Call {
                    break;
                }
                if p.mnemonic() == Mnemonic::Lea
                    && p.op0_kind() == OpKind::Register
                    && p.op0_register() == Register::R9
                    && p.op1_kind() == OpKind::Memory
                    && p.memory_base() == Register::RIP
                {
                    let t = p.ip_rel_memory_address();
                    if t >= ctx.rdata_lo && t < ctx.rdata_hi {
                        had_r9 = true;
                        if let Some(s) = ident_name(ctx.img, t, 80) {
                            found_r9 = Some(s);
                        }
                    }
                }
            }
            if let Some(s) = found_r9 {
                name = Some(s);
                break;
            }
            if had_r9 {
                if let Some(s) = stack_arg_name(insns, start, idx, ctx) {
                    name = Some(s);
                    break;
                }
            }
        }
    }

    let is_enum = detect_enum_flag(insns, ctx);

    Some(InitInfo {
        vtable,
        getter,
        setter,
        accessors,
        name,
        is_enum,
        style_b: false,
    })
}

fn find_style_b(insns: &[Instruction], ctx: &ExtCtx, slot: u64) -> Option<InitInfo> {
    let mut last_call = 0usize;
    for (idx, ins) in insns.iter().enumerate() {
        if ins.mnemonic() != Mnemonic::Call {
            continue;
        }
        let mut slot_lea: Option<usize> = None;
        for j in (last_call..idx).rev() {
            let p = &insns[j];
            if p.mnemonic() == Mnemonic::Lea
                && p.op_count() == 2
                && p.op0_kind() == OpKind::Register
                && p.op0_register() == Register::RCX
                && p.op1_kind() == OpKind::Memory
                && p.memory_base() == Register::RIP
            {
                if p.ip_rel_memory_address() == slot {
                    slot_lea = Some(j);
                    break;
                }
            }
        }
        if slot_lea.is_none() {
            last_call = idx + 1;
            continue;
        }
        let start = last_call;
        let mut name: Option<String> = None;
        let mut getter: Option<u64> = None;
        let mut setter: u64 = 0;
        let mut lea_by_reg: HashMap<Register, u64> = HashMap::new();
        for p in &insns[start..idx] {
            if p.mnemonic() == Mnemonic::Lea && p.op_count() == 2 && p.op0_kind() == OpKind::Register && p.op1_kind() == OpKind::Memory && p.memory_base() == Register::RIP {
                let dst = p.op0_register();
                let t = p.ip_rel_memory_address();
                if dst == Register::R9 && t >= ctx.text_lo && t < ctx.text_hi {
                    getter = Some(t);
                }
                if dst == Register::RDX && t >= ctx.rdata_lo && t < ctx.rdata_hi {
                    if let Some(s) = ident_name(ctx.img, t, 80) {
                        name = Some(s);
                    }
                }
                if t >= ctx.text_lo && t < ctx.text_hi {
                    lea_by_reg.insert(dst, t);
                }
            }
            if p.mnemonic() == Mnemonic::Mov
                && p.op_count() == 2
                && p.op0_kind() == OpKind::Memory
                && p.op1_kind() == OpKind::Register
                && p.memory_base() == Register::RSP
                && p.memory_displacement64() == 0x20
            {
                if let Some(&t) = lea_by_reg.get(&p.op1_register()) {
                    setter = t;
                }
            }
        }
        if let Some(g) = getter {
            return Some(InitInfo {
                vtable: 0,
                getter: g,
                setter,
                accessors: vec![(g, setter)],
                name,
                is_enum: false,
                style_b: true,
            });
        }
        last_call = idx + 1;
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AffBase {
    Rdx,
    R8,
}

fn norm_reg(r: Register) -> Option<Register> {
    use Register::*;
    let f = match r {
        AL | AH | AX | EAX | RAX => RAX,
        BL | BH | BX | EBX | RBX => RBX,
        CL | CH | CX | ECX | RCX => RCX,
        DL | DH | DX | EDX | RDX => RDX,
        SIL | SI | ESI | RSI => RSI,
        DIL | DI | EDI | RDI => RDI,
        BPL | BP | EBP | RBP => RBP,
        SPL | SP | ESP | RSP => RSP,
        R8L | R8W | R8D | R8 => R8,
        R9L | R9W | R9D | R9 => R9,
        R10L | R10W | R10D | R10 => R10,
        R11L | R11W | R11D | R11 => R11,
        R12L | R12W | R12D | R12 => R12,
        R13L | R13W | R13D | R13 => R13,
        R14L | R14W | R14D | R14 => R14,
        R15L | R15W | R15D | R15 => R15,
        _ => return Option::None,
    };
    Some(f)
}

fn reg_size(r: Register) -> usize {
    use Register::*;
    match r {
        AL | CL | DL | BL | AH | CH | DH | BH | SPL | BPL | SIL | DIL | R8L | R9L | R10L | R11L
        | R12L | R13L | R14L | R15L => 1,
        AX | CX | DX | BX | SP | BP | SI | DI | R8W | R9W | R10W | R11W | R12W | R13W | R14W
        | R15W => 2,
        EAX | ECX | EDX | EBX | ESP | EBP | ESI | EDI | R8D | R9D | R10D | R11D | R12D | R13D
        | R14D | R15D => 4,
        RAX | RBX | RCX | RDX | RSP | RBP | RSI | RDI | R8 | R9 | R10 | R11 | R12 | R13 | R14
        | R15 => 8,
        _ => 0,
    }
}

fn k_from_vtable(ctx: &ExtCtx, vtable: u64) -> Option<u64> {
    if vtable == 0 {
        return None;
    }
    let off = usize::try_from(vtable).ok()?;
    if off + 0x50 >= ctx.img.len() {
        return None;
    }
    let mut counts: HashMap<u64, usize> = HashMap::new();
    for i in 1..=9usize {
        let ent_off = off + i * 8;
        let v = rd64(ctx.img, ent_off);
        if v < ctx.base {
            continue;
        }
        let rva = v - ctx.base;
        if rva < ctx.text_lo || rva >= ctx.text_hi {
            continue;
        }
        let insns = decode_seq(ctx.img, rva, 256, 48);
        let mut aff: HashMap<Register, (AffBase, i64)> = HashMap::new();
        aff.insert(Register::RDX, (AffBase::Rdx, 0));
        aff.insert(Register::R8, (AffBase::R8, 0));
        for ins in insns {
            let mn = ins.mnemonic();
            if mn == Mnemonic::Lea && ins.op_count() == 2 && ins.op0_kind() == OpKind::Register {
                let dst = norm_reg(ins.op0_register());
                let size_ok = reg_size(ins.op0_register()) >= 8;
                if ins.op1_kind() == OpKind::Memory
                    && ins.memory_base() != Register::None
                    && ins.memory_base() != Register::RIP
                    && ins.memory_index() == Register::None
                {
                    let breg = norm_reg(ins.memory_base());
                    let disp = ins.memory_displacement64() as i64;
                    let mut newaff: Option<(AffBase, i64)> = None;
                    if let Some(br) = breg {
                        if let Some(&(b, d)) = aff.get(&br) {
                            newaff = Some((b, d.wrapping_add(disp)));
                        }
                    }
                    if let Some(dr) = dst {
                        if size_ok {
                            match newaff {
                                Some(v) => {
                                    aff.insert(dr, v);
                                }
                                None => {
                                    aff.remove(&dr);
                                }
                            }
                        } else {
                            aff.remove(&dr);
                        }
                    }
                } else if let Some(dr) = dst {
                    aff.remove(&dr);
                }
            } else if mn == Mnemonic::Mov && ins.op_count() == 2 {
                if ins.op0_kind() == OpKind::Register {
                    let dst_raw = ins.op0_register();
                    if let Some(dr) = norm_reg(dst_raw) {
                        if reg_size(dst_raw) >= 8 && ins.op1_kind() == OpKind::Register {
                            let src = norm_reg(ins.op_register(1));
                            let val = src.and_then(|s| aff.get(&s).copied());
                            match val {
                                Some(v) => {
                                    aff.insert(dr, v);
                                }
                                None => {
                                    aff.remove(&dr);
                                }
                            }
                        } else {
                            aff.remove(&dr);
                        }
                    }
                }
            } else if (mn == Mnemonic::Add || mn == Mnemonic::Sub)
                && ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
            {
                if let Some(dr) = norm_reg(ins.op0_register()) {
                    if let Some(&(b, d)) = aff.get(&dr).clone() {
                        if ins.op1_kind() == OpKind::Immediate8 || ins.op1_kind() == OpKind::Immediate32 || ins.op1_kind() == OpKind::Immediate8to32 || ins.op1_kind() == OpKind::Immediate32to64 {
                            let imm = ins.immediate32to64();
                            let delta = if mn == Mnemonic::Sub { -imm } else { imm };
                            aff.insert(dr, (b, d.wrapping_add(delta)));
                        } else if ins.op1_kind() == OpKind::Register {
                            if let Some(sr) = norm_reg(ins.op_register(1)) {
                                if let Some(&(b2, d2)) = aff.get(&sr) {
                                    if b2 == b {
                                        let delta = if mn == Mnemonic::Sub { -d2 } else { d2 };
                                        aff.insert(dr, (b, d.wrapping_add(delta)));
                                    } else {
                                        aff.remove(&dr);
                                    }
                                } else {
                                    aff.remove(&dr);
                                }
                            } else {
                                aff.remove(&dr);
                            }
                        } else {
                            aff.remove(&dr);
                        }
                    }
                }
            } else if mn == Mnemonic::Call || mn == Mnemonic::Jmp {
                if let Some(&(b, disp)) = aff.get(&Register::RCX) {
                    let ok = matches!(b, AffBase::Rdx | AffBase::R8) && disp > 0 && disp <= 0x10000;
                    if ok {
                        *counts.entry(disp as u64).or_insert(0) += 1;
                    }
                }
                if mn == Mnemonic::Call {
                    for r in [
                        Register::RCX,
                        Register::RDX,
                        Register::RAX,
                        Register::R8,
                        Register::R9,
                        Register::R10,
                        Register::R11,
                    ] {
                        aff.remove(&r);
                    }
                } else {
                    break;
                }
            } else if mn == Mnemonic::Ret || mn == Mnemonic::Retf || mn == Mnemonic::Int3 {
                break;
            }
        }
    }
    counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(&a.0)))
        .map(|(d, _)| d)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Tag {
    This,
    Out,
    Mem(i64),
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EvKind {
    Mem,
    MemW,
    Cmp,
    Lea,
    Deref,
    Other,
}

struct Ev {
    disp: i64,
    kind: EvKind,
    this: bool,
}

fn read_at(regs: &HashMap<Register, Tag>, base: Register, disp: i64, kind: EvKind, ev: &mut Vec<Ev>) {
    if let Some(br) = norm_reg(base) {
        match regs.get(&br) {
            Some(Tag::This) => ev.push(Ev { disp, kind, this: true }),
            Some(Tag::Mem(d)) => {
                if disp != 0 {
                    ev.push(Ev { disp: *d, kind: EvKind::Deref, this: false });
                }
            }
            _ => {}
        }
    }
}

fn is_mov_family(mn: Mnemonic) -> bool {
    matches!(
        mn,
        Mnemonic::Mov
            | Mnemonic::Movzx
            | Mnemonic::Movsx
            | Mnemonic::Movsxd
            | Mnemonic::Movss
            | Mnemonic::Movsd
            | Mnemonic::Movsb
            | Mnemonic::Movsw
            | Mnemonic::Movsq
            | Mnemonic::Movups
            | Mnemonic::Movupd
            | Mnemonic::Movaps
            | Mnemonic::Movapd
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Movd
            | Mnemonic::Movq
            | Mnemonic::Movbe
            | Mnemonic::Movnti
            | Mnemonic::Movntdq
            | Mnemonic::Movntdqa
            | Mnemonic::Movntq
            | Mnemonic::Movntps
            | Mnemonic::Movntpd
            | Mnemonic::Movlps
            | Mnemonic::Movhps
            | Mnemonic::Movlpd
            | Mnemonic::Movhpd
            | Mnemonic::Movddup
            | Mnemonic::Movsldup
            | Mnemonic::Movshdup
            | Mnemonic::Movhlps
            | Mnemonic::Movlhps
            | Mnemonic::Movmskps
            | Mnemonic::Movmskpd
    )
}

fn is_cmov(mn: Mnemonic) -> bool {
    matches!(
        mn,
        Mnemonic::Cmove
            | Mnemonic::Cmovne
            | Mnemonic::Cmovl
            | Mnemonic::Cmovle
            | Mnemonic::Cmovg
            | Mnemonic::Cmovge
            | Mnemonic::Cmova
            | Mnemonic::Cmovae
            | Mnemonic::Cmovb
            | Mnemonic::Cmovbe
            | Mnemonic::Cmovp
            | Mnemonic::Cmovnp
            | Mnemonic::Cmovo
            | Mnemonic::Cmovno
            | Mnemonic::Cmovs
            | Mnemonic::Cmovns
    )
}

fn is_setcc(mn: Mnemonic) -> bool {
    matches!(
        mn,
        Mnemonic::Sete
            | Mnemonic::Setne
            | Mnemonic::Setl
            | Mnemonic::Setle
            | Mnemonic::Setg
            | Mnemonic::Setge
            | Mnemonic::Seta
            | Mnemonic::Setae
            | Mnemonic::Setb
            | Mnemonic::Setbe
            | Mnemonic::Setp
            | Mnemonic::Setnp
            | Mnemonic::Seto
            | Mnemonic::Setno
            | Mnemonic::Sets
            | Mnemonic::Setns
    )
}

fn is_jcc(mn: Mnemonic) -> bool {
    matches!(
        mn,
        Mnemonic::Jo
            | Mnemonic::Jno
            | Mnemonic::Jb
            | Mnemonic::Jae
            | Mnemonic::Jne
            | Mnemonic::Je
            | Mnemonic::Jbe
            | Mnemonic::Ja
            | Mnemonic::Js
            | Mnemonic::Jns
            | Mnemonic::Jp
            | Mnemonic::Jnp
            | Mnemonic::Jl
            | Mnemonic::Jge
            | Mnemonic::Jle
            | Mnemonic::Jg
            | Mnemonic::Jcxz
            | Mnemonic::Jecxz
            | Mnemonic::Jrcxz
    )
}

fn state_key(addr: u64, regs: &HashMap<Register, Tag>) -> (u64, Vec<(u16, i8, i64)>) {
    let mut v: Vec<(u16, i8, i64)> = regs
        .iter()
        .map(|(r, t)| {
            let (code, d) = match t {
                Tag::This => (1i8, 0i64),
                Tag::Out => (4i8, 0i64),
                Tag::Mem(x) => (2i8, *x),
                Tag::Other => (3i8, 0i64),
            };
            (*r as u16, code, d)
        })
        .collect();
    v.sort_unstable();
    (addr, v)
}

fn getter_disp(ctx: &ExtCtx, getter_rva: u64, suppress_cond: bool) -> Option<i64> {
    if let Some((b, e)) = func_of(ctx.funcs, getter_rva) {
        if e.saturating_sub(b) > 0x300 {
            return None;
        }
    }
    let img = ctx.img;
    let mut ev: Vec<Ev> = Vec::new();
    let mut init: HashMap<Register, Tag> = HashMap::new();
    init.insert(Register::RCX, Tag::This);
    let mut work: VecDeque<(u64, HashMap<Register, Tag>)> = VecDeque::new();
    work.push_back((getter_rva, init));
    let mut seen: HashSet<(u64, Vec<(u16, i8, i64)>)> = HashSet::new();
    let mut steps = 0usize;
    while let Some((start, st)) = work.pop_front() {
        let mut regs = st;
        let mut addr = start;
        while steps < 600 {
            let key = state_key(addr, &regs);
            if !seen.insert(key) {
                break;
            }
            let ins = match decode_one(img, addr) {
                Some(i) => i,
                None => break,
            };
            steps += 1;
            let mn = ins.mnemonic();
            if mn == Mnemonic::Int3 {
                break;
            }
            if mn == Mnemonic::Lea
                && ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Memory
            {
                let bidx = ins.memory_index();
                let braw = ins.memory_base();
                let disp = ins.memory_displacement64() as i64;
                let dst_raw = ins.op_register(0);
                let mut dst_tag = Tag::Other;
                if bidx == Register::None && braw != Register::None && braw != Register::RIP {
                    if let Some(breg) = norm_reg(braw) {
                        match regs.get(&breg).copied() {
                            Some(Tag::This) => {
                                ev.push(Ev { disp, kind: EvKind::Lea, this: true });
                                dst_tag = Tag::Mem(disp);
                            }
                            _ => {
                                dst_tag = Tag::Other;
                            }
                        }
                    }
                }
                if let Some(dr) = norm_reg(dst_raw) {
                    if reg_size(dst_raw) >= 8 {
                        regs.insert(dr, dst_tag);
                    } else {
                        regs.insert(dr, Tag::Other);
                    }
                }
            } else if is_mov_family(mn) && ins.op_count() >= 2 {
                if ins.op_kind(0) == OpKind::Memory {
                    let b = ins.memory_base();
                    if b != Register::None && b != Register::RIP && ins.memory_index() == Register::None {
                        let d = ins.memory_displacement64() as i64;
                        read_at(&regs, b, d, EvKind::MemW, &mut ev);
                    }
                }
                if ins.op_kind(1) == OpKind::Memory {
                    let b = ins.memory_base();
                    if b != Register::None && b != Register::RIP && ins.memory_index() == Register::None {
                        let d = ins.memory_displacement64() as i64;
                        read_at(&regs, b, d, EvKind::Mem, &mut ev);
                    }
                }
                if ins.op_kind(0) == OpKind::Register {
                    let dst_raw = ins.op_register(0);
                    if let Some(dr) = norm_reg(dst_raw) {
                        if reg_size(dst_raw) >= 8 && ins.op_kind(1) == OpKind::Register {
                            let src = norm_reg(ins.op_register(1));
                            let val = src.and_then(|s| regs.get(&s).copied()).unwrap_or(Tag::Other);
                            regs.insert(dr, val);
                        } else {
                            regs.insert(dr, Tag::Other);
                        }
                    }
                }
            } else if (mn == Mnemonic::Cmp || mn == Mnemonic::Test) && ins.op_count() >= 1 {
                let n = ins.op_count();
                for k in 0..n {
                    if ins.op_kind(k) == OpKind::Memory {
                        let b = ins.memory_base();
                        if b != Register::None && b != Register::RIP && ins.memory_index() == Register::None {
                            let d = ins.memory_displacement64() as i64;
                            read_at(&regs, b, d, EvKind::Cmp, &mut ev);
                        }
                    }
                }
            } else if (mn == Mnemonic::Add
                || mn == Mnemonic::Sub
                || mn == Mnemonic::And
                || mn == Mnemonic::Or
                || mn == Mnemonic::Xor)
                && ins.op_count() >= 1
                && ins.op_kind(0) == OpKind::Register
            {
                if let Some(dr) = norm_reg(ins.op_register(0)) {
                    regs.insert(dr, Tag::Other);
                }
            } else if is_cmov(mn) && ins.op_count() == 2 && ins.op_kind(0) == OpKind::Register {
                if let Some(dr) = norm_reg(ins.op_register(0)) {
                    let cur = regs.get(&dr).copied().unwrap_or(Tag::Other);
                    let src = if ins.op_kind(1) == OpKind::Register {
                        norm_reg(ins.op_register(1)).and_then(|s| regs.get(&s).copied()).unwrap_or(Tag::Other)
                    } else {
                        Tag::Other
                    };
                    if suppress_cond && cur != src {
                        if let Tag::Mem(d) = cur {
                            ev.push(Ev { disp: d, kind: EvKind::Deref, this: false });
                        }
                        if let Tag::Mem(d) = src {
                            ev.push(Ev { disp: d, kind: EvKind::Deref, this: false });
                        }
                    }
                    let newtag = if cur == src {
                        cur
                    } else if cur == Tag::This || src == Tag::This {
                        Tag::This
                    } else if cur == Tag::Out || src == Tag::Out {
                        Tag::Out
                    } else if matches!(cur, Tag::Mem(_)) {
                        cur
                    } else if matches!(src, Tag::Mem(_)) {
                        src
                    } else {
                        Tag::Other
                    };
                    regs.insert(dr, newtag);
                }
            } else if mn == Mnemonic::Call {
                for r in [
                    Register::RCX,
                    Register::RDX,
                    Register::RAX,
                    Register::R8,
                    Register::R9,
                    Register::R10,
                    Register::R11,
                ] {
                    regs.remove(&r);
                }
            } else if mn == Mnemonic::Pop && ins.op_count() >= 1 && ins.op_kind(0) == OpKind::Register {
                if let Some(dr) = norm_reg(ins.op_register(0)) {
                    regs.insert(dr, Tag::Other);
                }
            } else if is_setcc(mn) && ins.op_count() >= 1 && ins.op_kind(0) == OpKind::Register {
                if let Some(dr) = norm_reg(ins.op_register(0)) {
                    regs.insert(dr, Tag::Other);
                }
            }
            if mn == Mnemonic::Ret || mn == Mnemonic::Retf || mn == Mnemonic::Jmp {
                break;
            }
            if is_jcc(mn) && ins.op_count() >= 1 && ins.op_kind(0) == OpKind::NearBranch64 {
                let target = ins.near_branch_target();
                work.push_back((target, regs.clone()));
                addr = ins.next_ip();
                continue;
            }
            addr = ins.next_ip();
        }
    }
    let derefed: HashSet<i64> = ev
        .iter()
        .filter(|e| e.kind == EvKind::Deref && !e.this)
        .map(|e| e.disp)
        .collect();
    let mut counts: HashMap<i64, usize> = HashMap::new();
    for e in &ev {
        let ok = match e.kind {
            EvKind::Mem | EvKind::Cmp => e.this,
            EvKind::Lea => e.this && e.disp >= 0 && !derefed.contains(&e.disp),
            _ => false,
        };
        if ok {
            *counts.entry(e.disp).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(&a.0)))
        .map(|(d, _)| d)
}

fn scan_disp(ins: &Instruction) -> Option<i64> {
    let mut has_mem = false;
    for i in 0..ins.op_count() {
        if ins.op_kind(i) == OpKind::Memory {
            has_mem = true;
            break;
        }
    }
    if !has_mem {
        return None;
    }
    let b = ins.memory_base();
    if b == Register::None
        || b == Register::RIP
        || b == Register::RSP
        || b == Register::RBP
        || b == Register::R11
    {
        return None;
    }
    let d = ins.memory_displacement64() as i64;
    if d > 0 {
        Some(d)
    } else {
        None
    }
}

fn scan_classify(ins: &Instruction, reads: &mut Vec<i64>, writes: &mut Vec<i64>) {
    let mn = ins.mnemonic();
    let mem0 = ins.op_count() > 0 && ins.op_kind(0) == OpKind::Memory;
    let mem1 = ins.op_count() > 1 && ins.op_kind(1) == OpKind::Memory;
    if !mem0 && !mem1 {
        return;
    }
    let d = match scan_disp(ins) {
        Some(d) => d,
        None => return,
    };
    if is_mov_family(mn) {
        if mem0 {
            writes.push(d);
        }
        if mem1 {
            reads.push(d);
        }
    } else if mn == Mnemonic::Lea || mn == Mnemonic::Cmp || mn == Mnemonic::Test || is_cmov(mn) {
        reads.push(d);
    } else if is_setcc(mn) {
        if mem0 {
            writes.push(d);
        }
    } else if matches!(
        mn,
        Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Adc
            | Mnemonic::Sbb
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Neg
            | Mnemonic::Not
            | Mnemonic::Imul
            | Mnemonic::Rol
            | Mnemonic::Ror
            | Mnemonic::Shl
            | Mnemonic::Shr
            | Mnemonic::Sar
    ) {
        reads.push(d);
        writes.push(d);
    } else {
        reads.push(d);
    }
}

fn scan_cfg(ctx: &ExtCtx, start: u64) -> (Vec<i64>, Vec<i64>) {
    let mut seen: HashSet<u64> = HashSet::new();
    let mut work: Vec<u64> = Vec::new();
    work.push(start);
    let mut reads: Vec<i64> = Vec::new();
    let mut writes: Vec<i64> = Vec::new();
    let mut n = 0usize;
    while let Some(mut cur) = work.pop() {
        while !seen.contains(&cur) && n < 4000 {
            seen.insert(cur);
            let ins = match decode_one(ctx.img, cur) {
                Some(i) => i,
                None => break,
            };
            n += 1;
            scan_classify(&ins, &mut reads, &mut writes);
            let mn = ins.mnemonic();
            if mn == Mnemonic::Ret || mn == Mnemonic::Retf || mn == Mnemonic::Int3 {
                break;
            }
            if mn == Mnemonic::Jmp {
                if ins.op_count() > 0 && ins.op_kind(0) == OpKind::NearBranch64 {
                    cur = ins.near_branch_target();
                    continue;
                }
                break;
            }
            if is_jcc(mn) && ins.op_count() > 0 && ins.op_kind(0) == OpKind::NearBranch64 {
                work.push(ins.near_branch_target());
            }
            cur = ins.next_ip();
        }
    }
    (reads, writes)
}

fn getter_scan(ctx: &ExtCtx, accessors: &[(u64, u64)]) -> Option<i64> {
    for &(g, s) in accessors.iter().rev() {
        if g == 0 || s == 0 {
            continue;
        }
        let (gr, _) = scan_cfg(ctx, g);
        let (_, sw) = scan_cfg(ctx, s);
        let rset: HashSet<i64> = gr.into_iter().filter(|d| *d > 0).collect();
        for d in sw {
            if d > 0 && rset.contains(&d) {
                return Some(d);
            }
        }
    }
    None
}

struct RowState {
    class: String,
    idx: usize,
    slot: u64,
    prop: Option<String>,
    init: u64,
    vtable: u64,
    getter: u64,
    setter: u64,
    accessors: Vec<(u64, u64)>,
    k: Option<u64>,
    enum_flag: bool,
    style_b: bool,
}

fn apply_pair_names(rows: &mut [RowState], names: &[String]) -> usize {
    if names.is_empty() || rows.is_empty() {
        return 0;
    }
    let mut changed = 0usize;
    if rows.len() == names.len() {
        for (r, n) in rows.iter_mut().zip(names.iter()) {
            if !n.is_empty() && r.prop.as_deref() != Some(n.as_str()) {
                r.prop = Some(n.clone());
                changed += 1;
            }
        }
        return changed;
    }
    let mut anchors: Vec<(usize, usize)> = Vec::new();
    let mut j = 0usize;
    for (i, r) in rows.iter().enumerate() {
        let p = match r.prop.as_deref() {
            Some(p) if !p.is_empty() => p,
            _ => continue,
        };
        if let Some(k) = (j..names.len()).find(|&k| names[k] == p) {
            anchors.push((i, k));
            j = k + 1;
        }
    }
    let mut seg_row = 0usize;
    let mut seg_name = 0usize;
    let total_rows = rows.len();
    let mut process = |ri: usize, ni: usize| -> usize {
        let mut c = 0usize;
        let mut cur = seg_name;
        for r_i in seg_row..ri {
            let blank = rows[r_i]
                .prop
                .as_deref()
                .map(|s| s.is_empty())
                .unwrap_or(true);
            if blank && cur < ni {
                let nm = &names[cur];
                if !nm.is_empty() {
                    rows[r_i].prop = Some(nm.clone());
                    c += 1;
                }
                cur += 1;
            }
        }
        seg_row = ri + 1;
        seg_name = ni + 1;
        c
    };
    for &(ri, ni) in &anchors {
        changed += process(ri, ni);
    }
    changed += process(total_rows, names.len());
    changed
}

fn add_prop(props: &mut Vec<(String, u64)>, name: &str, off: u64) {
    if !props.iter().any(|(n, _)| n == name) {
        props.push((name.to_string(), off));
    }
}

fn merge_props(dst: &mut Vec<(String, u64)>, src: Vec<(String, u64)>) {
    for (n, o) in src {
        add_prop(dst, &n, o);
    }
}

fn find_real_datamodel(ctx: &ExtCtx) -> Option<u64> {
    let needle = b"[FLog::LuaAppExperienceController] LuaAppExperienceController: EnableLuaAppScriptErrorListener";
    let mut pos = None;
    let mut i = 0usize;
    while i + needle.len() <= ctx.img.len() {
        if &ctx.img[i..i + needle.len()] == needle {
            pos = Some(i as u64);
            break;
        }
        i += 1;
    }
    let rva = pos?;
    let refs = ctx.data_refs.get(&rva)?;
    let rf = *refs.first()?;
    let insns = decode_seq(ctx.img, rf, 0x200, 160);
    for ins in insns {
        if ins.mnemonic() != Mnemonic::Lea || ins.op_count() < 2 || ins.op_kind(1) != OpKind::Memory {
            continue;
        }
        let base = ins.memory_base();
        if base == Register::None
            || base == Register::RIP
            || base == Register::RSP
            || base == Register::RBP
            || ins.memory_index() != Register::None
        {
            continue;
        }
        let d = ins.memory_displacement64();
        if d >= 0x100 && d < 0x800 {
            return Some(d + 8);
        }
    }
    None
}

fn post_process(out: &mut ExternalHeader, ctx: &ExtCtx) {
    if ctx.fake_datamodel != 0 {
        let fdm = out.classes.entry("FakeDataModel".to_string()).or_default();
        add_prop(fdm, "Pointer", ctx.fake_datamodel);
        let real = find_real_datamodel(ctx).unwrap_or(0x1f8);
        add_prop(fdm, "RealDataModel", real);
    }
    if let Some(props) = out.classes.get_mut("Instance") {
        let old_name = props.iter().find(|(n, _)| n == "Name").map(|(_, o)| *o);
        if let Some(old) = old_name {
            for (n, o) in props.iter_mut() {
                if n == "Name" {
                    *o = 0;
                }
            }
            add_prop(props, "NameContainer", old);
        }
        add_prop(props, "ClassName", 0x8);
        add_prop(props, "ClassDescriptor", 0x18);
        add_prop(props, "ChildrenStart", 0x70);
        add_prop(props, "ChildrenEnd", 0x8);
        add_prop(props, "ChildrenLayout", 0x1);
    }

    if let Some(g2) = out.classes.remove("GuiBase2d") {
        let dst = out.classes.entry("GuiBase2D".to_string()).or_default();
        merge_props(dst, g2);
    }

    let mut had_players = false;
    if let Some(pl) = out.classes.remove("Players") {
        had_players = true;
        if let Some(dst) = out.classes.get_mut("Player") {
            merge_props(dst, pl);
        } else {
            out.classes.insert("Player".to_string(), pl);
        }
    }
    if had_players {
        if let Some(p) = out.classes.get_mut("Player") {
            add_prop(p, "LocalPlayer", 0x118);
        }
    }

    if let Some(c) = out.classes.get_mut("Camera") {
        if let Some(cf) = c.iter().find(|(n, _)| n == "CFrame").map(|(_, o)| *o) {
            add_prop(c, "Rotation", cf);
            add_prop(c, "Position", cf + 0x24);
        }
    }

    let has_basepart = out.classes.contains_key("BasePart");
    if has_basepart {
        if let Some(bp) = out.classes.get_mut("BasePart") {
            add_prop(bp, "Primitive", 0x178);
        }
        let prim = out.classes.entry("Primitive".to_string()).or_default();
        add_prop(prim, "Position", 0xd4);
        add_prop(prim, "Rotation", 0xb0);
        add_prop(prim, "Size", 0x1c4);
    }
}

pub fn derive(ctx: &ExtCtx) -> ExternalHeader {
    let mut out = ExternalHeader::default();
    let templates = scan_templates(ctx);
    out.stats.templates = templates.len();
    let pair_names = scan_prop_pairs(ctx, &templates);
    let mut fails: Vec<(String, String, &'static str)> = Vec::new();
    let mut dbg_names = 0usize;

    let mut rows: Vec<RowState> = Vec::new();
    for t in &templates {
        let tpl_row_start = rows.len();
        for (pi, &slot) in t.slots.iter().enumerate() {
            out.stats.slots += 1;
            let mut cand_funcs: Vec<u64> = Vec::new();
            if let Some(refs) = ctx.data_refs.get(&slot) {
                let mut seen: Vec<u64> = Vec::new();
                for &rf in refs {
                    if let Some((b, _)) = func_of(ctx.funcs, rf) {
                        if !seen.contains(&b) {
                            seen.push(b);
                        }
                    }
                }
                cand_funcs = seen;
            }
            cand_funcs.sort_by_key(|f| {
                let n = ctx
                    .data_refs
                    .get(&slot)
                    .map(|refs| {
                        refs.iter()
                            .filter(|&&rf| matches!(func_of(ctx.funcs, rf), Some((b, _)) if b == *f))
                            .count()
                    })
                    .unwrap_or(0);
                std::cmp::Reverse(n)
            });
            let mut info: Option<(u64, InitInfo)> = None;
            let mut func_insns: Vec<(u64, Vec<Instruction>)> = Vec::new();
            for fstart in &cand_funcs {
                let fsize = func_end(ctx.funcs, *fstart).saturating_sub(*fstart).max(0x200);
                let insns = decode_seq(ctx.img, *fstart, (fsize as usize).min(0x4000).max(64), 1600);
                if let Some(ii) = find_init_info(&insns, ctx) {
                    info = Some((*fstart, ii));
                    break;
                }
                func_insns.push((*fstart, insns));
            }
            if info.is_none() {
                for (fstart, insns) in &func_insns {
                    if let Some(ii) = find_style_b(insns, ctx, slot) {
                        info = Some((*fstart, ii));
                        break;
                    }
                }
            }
            let (fstart, ii) = match info {
                Some(v) => v,
                None => {
                    if fails.len() < 64 {
                        fails.push((t.name.clone(), format!("#{}", pi), "no init"));
                    }
                    rows.push(RowState {
                        class: t.name.clone(),
                        idx: pi,
                        slot,
                        prop: None,
                        init: 0,
                        vtable: 0,
                        getter: 0,
                        setter: 0,
                        accessors: Vec::new(),
                        k: None,
                        enum_flag: false,
                        style_b: false,
                    });
                    continue;
                }
            };
            out.stats.init_found += 1;
            if ii.style_b {
                out.stats.style_b += 1;
            } else {
                out.stats.getset_found += 1;
            }
            let prop = ii.name.clone();
            if prop.is_some() {
                out.stats.name_found += 1;
            } else if ctx.debug && dbg_names < 20 {
                dbg_names += 1;
                eprintln!("[ext] no name: {} #{} init {:#x}", t.name, pi, fstart);
            }
            let k = if ii.style_b {
                None
            } else {
                let kv = k_from_vtable(ctx, ii.vtable);
                if kv.is_some() {
                    out.stats.k_found += 1;
                }
                kv
            };
            rows.push(RowState {
                class: t.name.clone(),
                idx: pi,
                slot,
                prop,
                init: fstart,
                vtable: ii.vtable,
                getter: ii.getter,
                setter: ii.setter,
                accessors: ii.accessors,
                k,
                enum_flag: ii.is_enum,
                style_b: ii.style_b,
            });
        }
        if let Some(names) = pair_names.get(&t.name) {
            out.stats.pair_names += apply_pair_names(&mut rows[tpl_row_start..], names);
        }
    }

    let mut k_by_class: HashMap<String, u64> = HashMap::new();
    {
        let mut counts: HashMap<String, HashMap<u64, usize>> = HashMap::new();
        for r in &rows {
            if let Some(k) = r.k {
                *counts.entry(r.class.clone()).or_default().entry(k).or_insert(0) += 1;
            }
        }
        for (cls, c) in counts {
            if let Some((k, _)) = c.into_iter().max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(&a.0))) {
                k_by_class.insert(cls, k);
            }
        }
    }

    let mut out_rows: Vec<String> = Vec::with_capacity(rows.len());
    for r in &rows {
        let mut row: Vec<String> = vec![
            r.class.clone(),
            r.idx.to_string(),
            format!("{:x}", r.slot),
            r.prop.clone().unwrap_or_default(),
            if r.init != 0 { format!("{:x}", r.init) } else { String::new() },
            if r.vtable != 0 { format!("{:x}", r.vtable) } else { String::new() },
            if r.getter != 0 { format!("{:x}", r.getter) } else { String::new() },
            if r.setter != 0 { format!("{:x}", r.setter) } else { String::new() },
            String::new(),
            String::new(),
            String::new(),
        ];
        let pname = match r.prop.clone() {
            Some(n) if !n.is_empty() => n,
            _ => {
                out_rows.push(row.join("\t"));
                continue;
            }
        };
        if r.enum_flag {
            out.stats.enum_skipped += 1;
            out_rows.push(row.join("\t"));
            continue;
        }
        let mut k = r.k;
        if k.is_none() {
            if let Some(&ck) = k_by_class.get(&r.class) {
                k = Some(ck);
                out.stats.k_inferred += 1;
            }
        }
        let k = match k {
            Some(k) => {
                row[8] = format!("{:x}", k);
                k
            }
            None => {
                if fails.len() < 192 {
                    fails.push((r.class.clone(), pname.clone(), "no K"));
                }
                out_rows.push(row.join("\t"));
                continue;
            }
        };
        if r.getter == 0 {
            if fails.len() < 256 {
                fails.push((r.class.clone(), pname.clone(), "no getter"));
            }
            out_rows.push(row.join("\t"));
            continue;
        }
        let has_setter = r.accessors.iter().any(|&(g, s)| g != 0 && s != 0);
        let gd = match getter_disp(ctx, r.getter, true) {
            Some(d) => Some(d),
            None => {
                if has_setter {
                    getter_scan(ctx, &r.accessors)
                } else {
                    getter_disp(ctx, r.getter, false)
                }
            }
        };
        match gd {
            Some(d) => {
                out.stats.getter_found += 1;
                if r.accessors.len() <= 1 {
                    out.stats.getter_simple += 1;
                }
                row[9] = format!("{:x}", d);
                let off_i = k as i64 + d;
                if off_i >= 0 {
                    let off = off_i as u64;
                    row[10] = format!("{:x}", off);
                    let entry = out.classes.entry(r.class.clone()).or_default();
                    if !entry.iter().any(|(n, _)| n == &pname) {
                        entry.push((pname, off));
                    }
                } else if fails.len() < 300 {
                    fails.push((r.class.clone(), pname.clone(), "negative offset"));
                }
            }
            None => {
                if fails.len() < 256 {
                    fails.push((r.class.clone(), pname.clone(), "no getter disp"));
                }
            }
        }
        out_rows.push(row.join("\t"));
    }

    post_process(&mut out, ctx);

    if let Some(path) = ctx.dump {
        let header = "class\tidx\tslot\tprop\tinit\tvtable\tgetter\tsetter\tk\tgdisp\toffset\n";
        let mut text = String::with_capacity(header.len() + out_rows.len() * 96);
        text.push_str(header);
        for r in &out_rows {
            text.push_str(r);
            text.push('\n');
        }
        let _ = std::fs::write(path, text);
    }

    for (_, v) in out.classes.iter_mut() {
        v.sort_by(|a, b| a.0.cmp(&b.0));
    }
    out.total = out.classes.values().map(|v| v.len()).sum();
    if ctx.debug {
        eprintln!("[ext] stats: {:?}", out.stats);
        eprintln!("[ext] classes: {} offsets: {}", out.classes.len(), out.total);
        eprintln!("[ext] fails ({} shown):", fails.len());
        for f in fails.iter().take(40) {
            eprintln!("[ext] fail {} {} {}", f.0, f.1, f.2);
        }
    }
    out
}

pub fn render(ext: &ExternalHeader, version: &str, elapsed_s: f64) -> String {
    let total = ext.total;
    let classes = ext.classes.len();
    let mut s = String::with_capacity(256 + total * 64);
    s.push_str(&format!(
        "// Oreo Dumper - {} - {} offsets ({} classes) - {:.2}s | {}\n",
        version,
        total,
        classes,
        elapsed_s,
        crate::oreo_data::K_HPP_LINK
    ));
    s.push_str("#include <cstdint>\n\nnamespace Offsets {\n");
    for (cls, props) in &ext.classes {
        s.push_str(&format!("    namespace {} {{\n", cls));
        let width = props.iter().map(|(n, _)| n.len()).max().unwrap_or(0) + 1;
        for (name, off) in props {
            let pad = width.saturating_sub(name.len());
            s.push_str(&format!(
                "        inline constexpr uintptr_t {}{}= 0x{:x};\n",
                name,
                " ".repeat(pad),
                off
            ));
        }
        s.push_str("    }\n");
    }
    s.push_str("}\n");
    s
}

pub fn write_file(
    path: &std::path::Path,
    ext: &ExternalHeader,
    version: &str,
    elapsed_s: f64,
) -> std::io::Result<()> {
    let text = render(ext, version, elapsed_s);
    std::fs::write(path, text)
}
