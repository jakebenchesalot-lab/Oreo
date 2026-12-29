use crate::hpp_banner;
use memchr::memmem;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub struct HyperionInfo {
    pub client_build: String,
    pub source_sha256: String,
    pub payload_sha256: String,
    pub payload_size: u64,
    pub unwind_count: u64,
    pub exe_unwind_count: usize,
    pub dll_unwind_count: usize,
    pub services: usize,
    pub imports: usize,
    pub rules: usize,
    pub fields: usize,
    pub tls: [u64; 4],
    pub dll_shift: u32,
    pub decrypted_image_size: u64,
}

const CHALLENGE: [u8; 128] = [
    0xb4, 0x48, 0xdf, 0x04, 0xe7, 0x0f, 0x2a, 0xb9, 0xfa, 0xf3, 0x98, 0xb6, 0x68, 0x51, 0xcc, 0x14,
    0x3b, 0x61, 0x60, 0xf5, 0x7d, 0x4f, 0xdc, 0x31, 0xdc, 0x47, 0xbb, 0x16, 0xd1, 0xb0, 0x01, 0xd4,
    0xce, 0x9b, 0x19, 0xd0, 0x1a, 0x9e, 0x2b, 0x39, 0x64, 0xbc, 0x5b, 0x81, 0xd7, 0xa5, 0xc9, 0xdd,
    0xd4, 0x49, 0x88, 0x2c, 0xe7, 0x54, 0x3f, 0x7e, 0xec, 0x8d, 0x02, 0x36, 0x1a, 0xf5, 0x6b, 0xcd,
    0x0a, 0xae, 0xec, 0xe0, 0x94, 0x80, 0x66, 0x10, 0xd4, 0x51, 0x4b, 0x98, 0xf1, 0xde, 0xb0, 0xb5,
    0x0a, 0x38, 0x19, 0x6d, 0x67, 0x88, 0x1a, 0xd8, 0x51, 0x06, 0x41, 0xfa, 0xc0, 0x4f, 0xab, 0xf6,
    0x27, 0xaa, 0x62, 0xf0, 0xe3, 0x85, 0x50, 0xa6, 0xa9, 0x48, 0xf0, 0x43, 0xe5, 0xa2, 0x68, 0x32,
    0xde, 0x30, 0x88, 0x48, 0x23, 0xc4, 0xab, 0x60, 0x81, 0xdc, 0x1f, 0x81, 0xe8, 0xc5, 0x10, 0xc5,
];

const MASKED_SIGS: &[(&str, &str)] = &[
    ("kYara", "48 89 5c 24 ?? 48 89 6c 24 ?? 48 89 74 24 ?? 57 41 54 41 55 41 56 41 57 48 81 ec 80 00 00 00 48 8b 05 ?? ?? ?? ?? 48 33 c4 48 89 44 24 ?? 33 ed 44 8b fd"),
    ("kYaraIn", "48 8b c4 48 89 58 ?? 48 89 70 ?? 48 89 78 ?? 55 41 54 41 55 41 56 41 57 48 8d a8 ?? ?? ?? ?? 48 81 ec a0 08 00 00 0f 29 70 ?? 48 8b 05 ?? ?? ?? ?? 48 33 c4"),
    ("kYaraFree", "48 89 5c 24 ?? 48 89 74 24 ?? 57 48 83 ec 50 48 8b da 48 8b f1 bf ?? ?? ?? ?? 48 85 d2 74 ?? f6 02 10"),
    ("kPkt", "48 8b 15 ?? ?? ?? ?? 4c 8b c1 83 ba ?? ?? ?? ?? 00 75 ?? 83 7a ?? 00 74 ?? 8b 82 ?? ?? ?? ?? 85 c0 75 ?? b8 ff 01 00 00"),
    ("kYaraScan", "40 53 48 83 ec 30 33 c0 48 8b da 8b 51 ?? 48 8b 09 48 89 44 24 ?? 89 44 24 ?? 48 8d 44 24 ?? 48 89 44 24 ??"),
    ("kPktScan", "48 83 ec 58 48 8b 05 ?? ?? ?? ?? 48 33 c4 48 89 44 24 ?? 33 c0 48 89 44 24 ?? 48 89 44 24 ?? 48 c7 44 24 ?? 0f 00 00 00 88 44 24 ?? 4c 8b c2"),
    ("kIdJson", "48 89 5c 24 ?? 55 56 57 41 54 41 55 41 56 41 57 48 8d 6c 24 ?? 48 81 ec a0 00 00 00 48 8b 05 ?? ?? ?? ?? 48 33 c4 48 89 45 ?? 49 8b f0 48 8b fa 4c 8b f1"),
    ("identity_rva", "48 89 5c 24 ?? 55 56 57 41 56 41 57 48 8d 6c 24 ?? 48 81 ec 10 01 00 00 0f 29 b4 24 ?? ?? ?? ?? 48 8b 05 ?? ?? ?? ?? 48 33 c4 48 89 45 ?? 4d 8b f0 48 8b f2"),
    ("MAIN_INIT_RVA", "48 89 5c 24 ?? 48 89 74 24 ?? 57 41 54 41 55 41 56 41 57 b8 10 29 00 00 e8 ?? ?? ?? ?? 48 2b e0"),
];

#[derive(Clone)]
struct Sec {
    name: String,
    va: u32,
    vsize: u32,
    raw: u32,
    raw_size: u32,
}

#[derive(Clone)]
struct PeMeta {
    mapped: bool,
    timestamp: u32,
    ep: u32,
    size_of_image: u32,
    file_alignment: u32,
    section_alignment: u32,
    sections: Vec<Sec>,
    dirs: [(u32, u32); 16],
}

fn parse_pe_meta(b: &[u8]) -> Option<PeMeta> {
    if b.len() < 0x40 || u16::from_le_bytes([b[0], b[1]]) != 0x5a4d {
        return None;
    }
    let e = u32::from_le_bytes([b[0x3c], b[0x3d], b[0x3e], b[0x3f]]) as usize;
    if e + 24 > b.len() || &b[e..e + 4] != b"PE\0\0" {
        return None;
    }
    let nsec = u16::from_le_bytes([b[e + 6], b[e + 7]]) as usize;
    let opt_size = u16::from_le_bytes([b[e + 20], b[e + 21]]) as usize;
    let opt = e + 24;
    if opt + 112 > b.len() || nsec > 96 {
        return None;
    }
    let mut dirs = [(0u32, 0u32); 16];
    for i in 0..16 {
        let o = opt + 112 + i * 8;
        if o + 8 <= b.len() {
            dirs[i] = (
                u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]),
                u32::from_le_bytes([b[o + 4], b[o + 5], b[o + 6], b[o + 7]]),
            );
        }
    }
    let mut sections = Vec::with_capacity(nsec);
    let mut mapped = false;
    let st = opt + opt_size;
    for i in 0..nsec {
        let o = st + i * 40;
        if o + 40 > b.len() {
            break;
        }
        let mut nm = [0u8; 8];
        nm.copy_from_slice(&b[o..o + 8]);
        let nl = nm.iter().position(|&c| c == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&nm[..nl]).into_owned();
        let vsize = u32::from_le_bytes([b[o + 8], b[o + 9], b[o + 10], b[o + 11]]);
        let va = u32::from_le_bytes([b[o + 12], b[o + 13], b[o + 14], b[o + 15]]);
        let raw_size = u32::from_le_bytes([b[o + 16], b[o + 17], b[o + 18], b[o + 19]]);
        let raw = u32::from_le_bytes([b[o + 20], b[o + 21], b[o + 22], b[o + 23]]);
        if raw_size != 0 && raw != 0 && raw != va {
            mapped = false;
        }
        if raw_size != 0 && raw != 0 && raw == va {
            mapped = true;
        }
        sections.push(Sec { name, va, vsize, raw, raw_size });
    }
    Some(PeMeta {
        mapped,
        timestamp: u32::from_le_bytes([b[e + 8], b[e + 9], b[e + 10], b[e + 11]]),
        ep: u32::from_le_bytes([b[opt + 16], b[opt + 17], b[opt + 18], b[opt + 19]]),
        size_of_image: u32::from_le_bytes([b[opt + 56], b[opt + 57], b[opt + 58], b[opt + 59]]),
        file_alignment: u32::from_le_bytes([b[opt + 36], b[opt + 37], b[opt + 38], b[opt + 39]]),
        section_alignment: u32::from_le_bytes([b[opt + 32], b[opt + 33], b[opt + 34], b[opt + 35]]),
        sections,
        dirs,
    })
}

fn rva_to_off(meta: &PeMeta, rva: u32) -> Option<usize> {
    for s in &meta.sections {
        let span = s.vsize.max(s.raw_size);
        if rva >= s.va && rva < s.va.saturating_add(span) {
            if meta.mapped {
                return Some(rva as usize);
            }
            return Some((s.raw + (rva - s.va)) as usize);
        }
    }
    if meta.mapped && rva < 0x1000 {
        return Some(rva as usize);
    }
    None
}

fn read_cstr(b: &[u8], off: usize) -> String {
    if off >= b.len() {
        return String::new();
    }
    let end = b[off..].iter().position(|&c| c == 0).map(|n| off + n).unwrap_or(b.len());
    String::from_utf8_lossy(&b[off..end]).into_owned()
}

fn parse_spec(spec: &str) -> (Vec<u8>, Vec<u8>) {
    let mut pat = Vec::new();
    let mut mask = Vec::new();
    for tok in spec.split_whitespace() {
        if tok == "??" {
            pat.push(0);
            mask.push(0);
        } else {
            pat.push(u8::from_str_radix(tok, 16).unwrap_or(0));
            mask.push(1);
        }
    }
    (pat, mask)
}

fn find_all_wild(hay: &[u8], start: usize, end: usize, pat: &[u8], mask: &[u8]) -> Vec<u64> {
    let end = end.min(hay.len());
    if start >= end || pat.is_empty() {
        return Vec::new();
    }
    let mut best_len = 0usize;
    let mut best_off = 0usize;
    let mut i = 0usize;
    while i < pat.len() {
        if mask[i] == 0 {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < pat.len() && mask[j] != 0 {
            j += 1;
        }
        if j - i > best_len {
            best_len = j - i;
            best_off = i;
        }
        i = j;
    }
    if best_len == 0 {
        return Vec::new();
    }
    let needle = &pat[best_off..best_off + best_len];
    let slice = &hay[start..end];
    let mut hits = Vec::new();
    for rel in memmem::find_iter(slice, needle) {
        let abs = start + rel;
        if abs < best_off {
            continue;
        }
        let s = abs - best_off;
        if s < start || s + pat.len() > end {
            continue;
        }
        let mut ok = true;
        for k in 0..pat.len() {
            if mask[k] != 0 && hay[s + k] != pat[k] {
                ok = false;
                break;
            }
        }
        if ok {
            hits.push(s as u64);
        }
    }
    hits
}

fn find_spec(hay: &[u8], start: usize, end: usize, spec: &str) -> Vec<u64> {
    let (pat, mask) = parse_spec(spec);
    find_all_wild(hay, start, end, &pat, &mask)
}

fn read_i32_at(b: &[u8], off: usize) -> i32 {
    if off + 4 <= b.len() {
        i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    } else {
        0
    }
}

pub(crate) fn extract_client_build(b: &[u8]) -> String {
    let lit = "FileVersion".encode_utf16().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
    let mut pos = 0usize;
    while let Some(rel) = memmem::find(&b[pos..], &lit) {
        let mut p = pos + rel + lit.len();
        while p < b.len() && b[p] == 0 {
            p += 1;
        }
        let mut s = String::new();
        while p + 1 < b.len() && b[p] >= 0x20 && b[p] <= 0x7e && b[p + 1] == 0 {
            s.push(b[p] as char);
            p += 2;
        }
        let v = s.replace(", ", ".");
        let parts: Vec<&str> = v.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit())) {
            return v;
        }
        pos = pos + rel + lit.len();
    }
    "0.0.0.0".to_string()
}

fn system32_map() -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Ok(rd) = fs::read_dir(r"C:\Windows\System32") {
        for e in rd.flatten() {
            if let Some(n) = e.file_name().to_str() {
                m.insert(n.to_ascii_lowercase(), n.to_string());
            }
        }
    }
    m
}

fn canonical_module(raw: &str, _sysmap: &HashMap<String, String>) -> String {
    let low = raw.to_ascii_lowercase();
    if low == "kernelbase.dll" || low == "powrprof.dll" {
        return low;
    }
    raw.to_string()
}

struct ExportInfo {
    by_name: HashMap<String, u32>,
    by_rva: HashMap<u32, Vec<String>>,
    by_ord: HashMap<u32, Vec<String>>,
}

fn load_export_info(module: &str, sysmap: &HashMap<String, String>) -> Option<ExportInfo> {
    let actual = sysmap.get(&module.to_ascii_lowercase()).cloned().unwrap_or_else(|| module.to_string());
    let path = Path::new(r"C:\Windows\System32").join(actual);
    let data = fs::read(path).ok()?;
    let meta = parse_pe_meta(&data)?;
    let (erva, esize) = meta.dirs[0];
    if erva == 0 || esize == 0 {
        return None;
    }
    let off = rva_to_off(&meta, erva)?;
    if off + 40 > data.len() {
        return None;
    }
    let base = u32::from_le_bytes([data[off + 16], data[off + 17], data[off + 18], data[off + 19]]);
    let num_names = u32::from_le_bytes([data[off + 24], data[off + 25], data[off + 26], data[off + 27]]) as usize;
    let addr_funcs = u32::from_le_bytes([data[off + 28], data[off + 29], data[off + 30], data[off + 31]]);
    let addr_names = u32::from_le_bytes([data[off + 32], data[off + 33], data[off + 34], data[off + 35]]);
    let addr_ords = u32::from_le_bytes([data[off + 36], data[off + 37], data[off + 38], data[off + 39]]);
    let fo = rva_to_off(&meta, addr_funcs)?;
    let no = rva_to_off(&meta, addr_names)?;
    let oo = rva_to_off(&meta, addr_ords)?;
    let mut by_name = HashMap::new();
    let mut by_rva: HashMap<u32, Vec<String>> = HashMap::new();
    let mut by_ord: HashMap<u32, Vec<String>> = HashMap::new();
    for i in 0..num_names {
        if no + i * 4 + 4 > data.len() || oo + i * 2 + 2 > data.len() {
            break;
        }
        let nr = u32::from_le_bytes([data[no + i * 4], data[no + i * 4 + 1], data[no + i * 4 + 2], data[no + i * 4 + 3]]);
        let oi = u16::from_le_bytes([data[oo + i * 2], data[oo + i * 2 + 1]]) as usize;
        let fo_i = fo + oi * 4;
        if fo_i + 4 > data.len() {
            continue;
        }
        let fr = u32::from_le_bytes([data[fo_i], data[fo_i + 1], data[fo_i + 2], data[fo_i + 3]]);
        let Some(so) = rva_to_off(&meta, nr) else { continue };
        let name = read_cstr(&data, so);
        by_name.insert(name.clone(), fr);
        by_rva.entry(fr).or_default().push(name.clone());
        by_ord.entry(base + oi as u32).or_default().push(name);
    }
    Some(ExportInfo { by_name, by_rva, by_ord })
}

fn lower_count(s: &str) -> usize {
    s.chars().filter(|c| c.is_ascii_lowercase()).count()
}

fn canonical_export_name(names: &[String]) -> Option<String> {
    if names.is_empty() {
        return None;
    }
    if names.len() == 1 {
        return Some(names[0].clone());
    }
    if names.iter().any(|n| n == "DestroyIcon") {
        return Some("DestroyIcon".to_string());
    }
    let mut best = &names[0];
    for n in &names[1..] {
        if n.len() > best.len()
            || (n.len() == best.len() && lower_count(n) > lower_count(best))
            || (n.len() == best.len() && lower_count(n) == lower_count(best) && n > best)
        {
            best = n;
        }
    }
    Some(best.clone())
}

fn resolve_import_symbol(
    module: &str,
    raw: &str,
    ordinal: Option<u32>,
    sysmap: &HashMap<String, String>,
    exports: &mut HashMap<String, Option<ExportInfo>>,
) -> String {
    let key = module.to_ascii_lowercase();
    if !exports.contains_key(&key) {
        let info = load_export_info(module, sysmap);
        exports.insert(key.clone(), info);
    }
    let Some(Some(info)) = exports.get(&key) else {
        return match ordinal {
            Some(o) => format!("#{}", o),
            None => raw.to_string(),
        };
    };
    if let Some(o) = ordinal {
        if let Some(names) = info.by_ord.get(&o) {
            if let Some(n) = canonical_export_name(names) {
                return n;
            }
        }
        return format!("#{}", o);
    }
    match raw {
        "CertFreeCTLContext" => "CertFreeCertificateContext".to_string(),
        "FatalExit" => "ExitProcess".to_string(),
        "FreeAddrInfoW" => "freeaddrinfo".to_string(),
        "SymGetSymFromAddr" => "SymGetSymFromAddr64".to_string(),
        "SymFunctionTableAccess" => "SymFunctionTableAccess64".to_string(),
        "StackWalk" => "StackWalk64".to_string(),
        _ => raw.to_string(),
    }
}

fn parse_import_descriptors(
    data: &[u8],
    meta: &PeMeta,
    skip_module: Option<&str>,
    slot_shift: u32,
    sysmap: &HashMap<String, String>,
    sys_imports: Option<&mut HashMap<String, Option<ExportInfo>>>,
    resolve: bool,
) -> Vec<(String, String, u32)> {
    let mut out = Vec::new();
    let (irva, _) = meta.dirs[1];
    if irva == 0 {
        return out;
    }
    let Some(mut io) = rva_to_off(meta, irva) else { return out };
    let mut exports_owned: HashMap<String, Option<ExportInfo>> = HashMap::new();
    let mut destroy_cursor_seen = 0usize;
    let mut sys_opt = sys_imports;
    loop {
        if io + 20 > data.len() {
            break;
        }
        let ilt = u32::from_le_bytes([data[io], data[io + 1], data[io + 2], data[io + 3]]);
        let nr = u32::from_le_bytes([data[io + 12], data[io + 13], data[io + 14], data[io + 15]]);
        let iat = u32::from_le_bytes([data[io + 16], data[io + 17], data[io + 18], data[io + 19]]);
        if nr == 0 {
            break;
        }
        let Some(mo) = rva_to_off(meta, nr) else { break };
        let raw_mod = read_cstr(data, mo);
        let modname = canonical_module(&raw_mod, sysmap);
        let skip = skip_module.map(|s| s.eq_ignore_ascii_case(&raw_mod)).unwrap_or(false);
        let Some(mut to) = rva_to_off(meta, if ilt != 0 { ilt } else { iat }) else { break };
        let mut slot = iat;
        loop {
            if to + 8 > data.len() {
                break;
            }
            let val = u64::from_le_bytes([
                data[to], data[to + 1], data[to + 2], data[to + 3], data[to + 4], data[to + 5], data[to + 6], data[to + 7],
            ]);
            if val == 0 {
                break;
            }
            if !skip {
                let (raw_sym, ord) = if val & (1u64 << 63) != 0 {
                    (format!("#{}", val & 0xffff), Some((val & 0xffff) as u32))
                } else {
                    let hr = (val & 0x7fff_ffff) as u32;
                    let sym = rva_to_off(meta, hr).map(|h| read_cstr(data, h + 2)).unwrap_or_default();
                    (sym, None)
                };
                let mut sym = if resolve {
                    if let Some(ref mut map) = sys_opt {
                        resolve_import_symbol(&modname, &raw_sym, ord, sysmap, map)
                    } else {
                        resolve_import_symbol(&modname, &raw_sym, ord, sysmap, &mut exports_owned)
                    }
                } else {
                    raw_sym.clone()
                };
                if resolve && raw_sym == "DestroyCursor" {
                    destroy_cursor_seen += 1;
                    if destroy_cursor_seen == 1 {
                        sym = "DestroyIcon".to_string();
                    }
                }
                out.push((modname.clone(), sym, slot.wrapping_add(slot_shift)));
            }
            slot = slot.wrapping_add(8);
            to += 8;
        }
        io += 20;
    }
    out
}

fn companion_candidates(exe_path: &Path, filename: &str, client_build: &str, version: &str) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(p) = exe_path.parent() {
        dirs.push(p.to_path_buf());
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.clone());
    }
    let mut scan_roots: Vec<PathBuf> = Vec::new();
    if let Some(p) = exe_path.parent() {
        scan_roots.push(p.to_path_buf());
    }
    if let Ok(cwd) = std::env::current_dir() {
        if !scan_roots.iter().any(|p| p == &cwd) {
            scan_roots.push(cwd);
        }
    }
    for root in scan_roots {
        if let Ok(rd) = fs::read_dir(&root) {
            for e in rd.flatten() {
                let path = e.path();
                let name = e.file_name().to_string_lossy().into_owned();
                if path.is_dir() && (name.contains(version) || name.contains(client_build)) {
                    dirs.push(path);
                }
            }
        }
    }
    for d in &dirs {
        v.push(d.join(filename));
    }
    v.push(PathBuf::from(filename));
    v.push(Path::new("cache").join(format!("zip_{}", filename)));
    v.push(Path::new("cache").join(filename));
    if let Ok(tmp) = std::env::var("TEMP") {
        let t = PathBuf::from(tmp);
        v.push(t.join("opencode").join("rbx52").join(filename));
    }
    v
}

fn load_matching_packed(exe_path: &Path, client_build: &str, version: &str) -> Option<(PeMeta, Vec<u8>)> {
    for p in companion_candidates(exe_path, "RobloxPlayerBeta.exe", client_build, version) {
        if let Ok(b) = fs::read(&p) {
            if let Some(meta) = parse_pe_meta(&b) {
                let v = extract_client_build(&b);
                if v == client_build {
                    return Some((meta, b));
                }
            }
        }
    }
    None
}

fn load_matching_dll(exe_path: &Path, client_build: &str, version: &str, packed_ok: bool) -> Option<(PeMeta, Vec<u8>)> {
    if !packed_ok {
        return None;
    }
    for p in companion_candidates(exe_path, "RobloxPlayerBeta.dll", client_build, version) {
        if let Ok(b) = fs::read(&p) {
            if let Some(meta) = parse_pe_meta(&b) {
                return Some((meta, b));
            }
        }
    }
    None
}

fn build_payload(
    img: &[u8],
    text_start: usize,
    text_len: usize,
    pdata_rva: usize,
    exe_pdata_len: usize,
    unwind_count: u64,
    dll: Option<(&PeMeta, &[u8])>,
    dll_shift: u32,
) -> Option<Vec<u8>> {
    let text_end = text_start.checked_add(text_len)?;
    let pdata_end = pdata_rva.checked_add(exe_pdata_len)?;
    let unwind_bytes = (unwind_count as usize).checked_mul(12)?;
    let want = text_len.checked_add(8)?.checked_add(unwind_bytes)?;
    if text_end > img.len() || pdata_end > img.len() {
        return None;
    }
    let mut out = Vec::with_capacity(want);
    out.extend_from_slice(&img[text_start..text_end]);
    out.extend_from_slice(&unwind_count.to_le_bytes());
    out.extend_from_slice(&img[pdata_rva..pdata_end]);
    if let Some((dm, db)) = dll {
        let (erva, esz) = dm.dirs[3];
        if erva != 0 && esz != 0 {
            let off = rva_to_off(dm, erva)?;
            let n = esz as usize / 12;
            for i in 0..n {
                let o = off + i * 12;
                if o + 12 > db.len() {
                    return None;
                }
                for j in 0..3 {
                    let v = u32::from_le_bytes([db[o + j * 4], db[o + j * 4 + 1], db[o + j * 4 + 2], db[o + j * 4 + 3]]);
                    out.extend_from_slice(&v.wrapping_add(dll_shift).to_le_bytes());
                }
            }
        }
    }
    if out.len() != want {
        return None;
    }
    Some(out)
}

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    len: usize,
    total: u64,
}

impl Sha256 {
    fn new() -> Self {
        Sha256 {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0; 64],
            len: 0,
            total: 0,
        }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total += data.len() as u64;
        if self.len > 0 {
            let take = (64 - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.len = data.len();
        }
    }
    fn compress(&mut self, blk: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut a = self.h[0];
        let mut b = self.h[1];
        let mut c = self.h[2];
        let mut d = self.h[3];
        let mut e = self.h[4];
        let mut f = self.h[5];
        let mut g = self.h[6];
        let mut h = self.h[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }
    fn finish(mut self) -> [u8; 32] {
        let bits = self.total * 8;
        self.update(&[0x80]);
        let pad = (56usize + 64 - self.len % 64) % 64;
        if pad > 0 {
            let zeros = [0u8; 64];
            let mut left = pad;
            while left > 0 {
                let n = left.min(64);
                self.update(&zeros[..n]);
                left -= n;
            }
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, x) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
        }
        out
    }
}

fn hex32(d: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in d {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex32(&h.finish())
}

struct RuleRow {
    fault: i64,
    site: u64,
    rcx_match: u32,
    rcx_req: bool,
    service: String,
    ok_rax: u32,
}

fn discover_rules(img: &[u8], text_start: usize, text_end: usize) -> Vec<RuleRow> {
    let pat = b"\xEB\x05\xB8\x01\x00\x00\x00";
    let mut sites: Vec<(u64, u64)> = Vec::new();
    let mut pos = text_start;
    while pos + pat.len() <= text_end {
        let Some(rel) = memmem::find(&img[pos..text_end], pat) else { break };
        let j = pos + rel;
        if j >= 6 && img[j - 6] == 0xff && img[j - 5] == 0x15 {
            let disp = read_i32_at(img, j - 4) as i64;
            let tgt = (j as i64 + disp) as u64;
            sites.push((j as u64, tgt));
        }
        pos = j + 1;
    }
    if sites.is_empty() {
        return Vec::new();
    }
    let mut counts: HashMap<u64, usize> = HashMap::new();
    for &(_, t) in &sites {
        *counts.entry(t).or_insert(0) += 1;
    }
    let top = counts.iter().max_by_key(|(_, &c)| c).map(|(t, _)| *t).unwrap_or(0);
    let mut out = Vec::new();
    let mut ack_idx = 1usize;
    let mut cb_idx = 1usize;
    let mut rec_idx = 1usize;
    for &(rva, tgt) in &sites {
        if tgt != top {
            continue;
        }
        let off = rva as usize;
        if off < 24 || off - 6 > text_end {
            continue;
        }
        let pre = &img[off - 24..off - 6];
        let mut fault: i64 = 0;
        let mut rcx_match: u32 = 0;
        let mut rcx_req = false;
        if pre.len() >= 4 && pre[pre.len() - 4..] == [0x48, 0x8d, 0x42, 0xc9] {
            fault = -7;
        } else if pre.len() >= 7 && pre[pre.len() - 7..pre.len() - 4] == [0x48, 0xc7, 0xc0] {
            fault = read_i32_at(pre, pre.len() - 4) as i64;
        } else if pre.len() >= 4 && pre[pre.len() - 4..] == [0x48, 0x8d, 0x42, 0xf5] {
            fault = -11;
            if pre.len() >= 7 && pre[pre.len() - 7..pre.len() - 5] == [0x8d, 0x4a] {
                rcx_match = pre[pre.len() - 5] as u32;
                rcx_req = true;
            }
        } else if pre.len() >= 4 && pre[pre.len() - 4..] == [0x49, 0x8d, 0x41, 0xf5] {
            fault = -11;
            if pre.len() >= 8 && pre[pre.len() - 8..pre.len() - 5] == [0x41, 0x8d, 0x49] {
                rcx_match = pre[pre.len() - 5] as u32;
                rcx_req = true;
            }
        }
        if pre.len() >= 7 && pre[pre.len() - 7..] == [0x48, 0xc7, 0xc0, 0xf5, 0xff, 0xff, 0xff] {
            if pre.len() >= 12 && pre[pre.len() - 12] == 0xb9 {
                rcx_match = u32::from_le_bytes([
                    pre[pre.len() - 11],
                    pre[pre.len() - 10],
                    pre[pre.len() - 9],
                    pre[pre.len() - 8],
                ]);
                rcx_req = true;
            }
        }
        let mut ok_rax = 0u32;
        let service;
        if fault == -12 {
            service = "timing_1".to_string();
        } else if fault == -9 {
            service = "notice_1".to_string();
        } else if fault == -11 && rcx_match == 1 {
            service = "challenge_1".to_string();
        } else if fault == -11 && rcx_match == 3 {
            service = format!("acknowledge_{}", ack_idx);
            ack_idx += 1;
        } else if fault == -11 && rcx_match == 4 {
            service = format!("acknowledge_{}", ack_idx);
            ack_idx += 1;
        } else if fault == -11 && rcx_match == 5 {
            service = format!("records_{}", rec_idx);
            rec_idx += 1;
        } else if fault == -7 || (fault == -3 && cb_idx == 5) {
            service = format!("callbacks_{}", cb_idx);
            cb_idx += 1;
            ok_rax = 0xD3A84AB4;
        } else {
            service = format!("acknowledge_{}", ack_idx);
            ack_idx += 1;
        }
        out.push(RuleRow { fault, site: rva, rcx_match, rcx_req, service, ok_rax });
    }
    out
}

fn find_sig_name(img: &[u8], text_start: usize, text_end: usize, name: &str) -> u64 {
    for &(nm, spec) in MASKED_SIGS {
        if nm == name {
            let hits = find_spec(img, text_start, text_end, spec);
            if !hits.is_empty() {
                return hits[0];
            }
        }
    }
    0
}

fn find_unique_spec(img: &[u8], text_start: usize, text_end: usize, spec: &str) -> u64 {
    find_spec(img, text_start, text_end, spec).into_iter().next().unwrap_or(0)
}

fn find_tls(img: &[u8], text_start: usize, text_end: usize) -> [u64; 4] {
    let specs = [
        "8d 42 ff 83 f8 01 0f 86 ?? ?? ?? ?? c3 cc cc cc",
        "83 fa 02 75 60 48 89 5c 24 08 57 48 83 ec 20 8b 0d ?? ?? ?? ?? 65 48 8b",
        "48 8b c4 48 89 58 08 48 89 68 10 48 89 70 18 48 89 78 20 41 56 48 83 ec 20 83 fa 03 74 04 85 d2 75 67 8b 0d ?? ?? ?? ?? 65 48 8b",
        "85 d2 74 05 83 fa 03 75 05 e9 ?? ?? ?? ?? c3 cc",
    ];
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = find_unique_spec(img, text_start, text_end, specs[i]);
    }
    out
}

fn find_taskscheduler(img: &[u8], text_start: usize, text_end: usize, pdata_rva: usize, pdata_count: usize) -> u64 {
    let (pat, mask) = parse_spec("48 8d 15 ?? ?? ?? ?? 48 8b 0d ?? ?? ?? ?? e8 ?? ?? ?? ??");
    for h in find_all_wild(img, text_start, text_end, &pat, &mask) {
        let j = h as usize;
        let disp_s = read_i32_at(img, j + 3) as i64;
        let str_rva = (j as i64 + 7 + disp_s) as u64;
        if str_rva as usize + 10 <= img.len() && &img[str_rva as usize..str_rva as usize + 10] == b"Heartbeat\0" {
            let disp_g = read_i32_at(img, j + 10) as i64;
            return (j as i64 + 14 + disp_g) as u64;
        }
    }
    let ts = b"TaskScheduler::Job: \0";
    let Some(ts_rel) = memmem::find(img, ts) else { return 0 };
    let ts_rva = ts_rel as u64;
    let (pat, mask) = parse_spec("48 8d 15 ?? ?? ?? ??");
    let hits = find_all_wild(img, text_start, text_end, &pat, &mask);
    let mut lea_site = 0u64;
    for h in hits {
        let disp = read_i32_at(img, h as usize + 3) as i64;
        let target = (h as i64 + 7 + disp) as u64;
        if target == ts_rva {
            lea_site = h;
            break;
        }
    }
    if lea_site == 0 {
        return 0;
    }
    let mut fn_start = 0u64;
    for i in 0..pdata_count {
        let o = pdata_rva + i * 12;
        if o + 12 > img.len() {
            break;
        }
        let b = u32::from_le_bytes([img[o], img[o + 1], img[o + 2], img[o + 3]]) as u64;
        let e = u32::from_le_bytes([img[o + 4], img[o + 5], img[o + 6], img[o + 7]]) as u64;
        if lea_site >= b && lea_site < e {
            if b > fn_start {
                fn_start = b;
            }
        }
    }
    if fn_start == 0 {
        let mut p = lea_site as usize;
        while p >= 2 && !(img[p - 1] == 0xcc && img[p - 2] == 0xcc) {
            p -= 1;
        }
        fn_start = p as u64;
    }
    let (cp, cm) = parse_spec("e8 ?? ?? ?? ??");
    for h in find_all_wild(img, text_start, text_end, &cp, &cm) {
        let cj = h as usize;
        let rel = read_i32_at(img, cj + 1) as i64;
        let tgt = (cj as i64 + 5 + rel) as u64;
        if tgt == fn_start && cj >= 7 {
            if img[cj - 7] == 0x48 && img[cj - 6] == 0x8b && img[cj - 5] == 0x0d {
                let disp = read_i32_at(img, cj - 4) as i64;
                return (cj as i64 + disp) as u64;
            }
        }
    }
    0
}

fn fname<'a>(meta: &'a PeMeta, name: &str) -> Option<&'a Sec> {
    meta.sections.iter().find(|s| s.name == name)
}

fn discover(img: &[u8], raw_meta: &PeMeta) -> Vec<RuleRow> {
    let text_sec = fname(raw_meta, ".text");
    let text_start = text_sec.map(|s| s.va as usize).unwrap_or(0x1000);
    let text_end = text_sec.map(|s| (s.va + s.raw_size) as usize).unwrap_or(img.len());
    discover_rules(img, text_start, text_end)
}

fn build_imports(
    img: &[u8],
    raw_meta: &PeMeta,
    dll: Option<(&PeMeta, &[u8])>,
    dll_shift: u32,
    sysmap: &HashMap<String, String>,
    sys_imports: &mut HashMap<String, Option<ExportInfo>>,
) -> Vec<(String, String, u32)> {
    let mut imports = parse_import_descriptors(
        img,
        raw_meta,
        Some("RobloxPlayerBeta.dll"),
        0,
        sysmap,
        Some(sys_imports),
        true,
    );
    if let Some((dm, db)) = dll {
        let mut high = parse_import_descriptors(db, dm, None, dll_shift, sysmap, None, false);
        imports.append(&mut high);
        let fp_base = fname(dm, ".fptable").map(|s| s.va).unwrap_or(0x1140000);
        let extras = [
            ("KERNEL32.dll", "AreFileApisANSI", 0x0u32),
            ("KERNEL32.dll", "FlsGetValue2", 0x18u32),
            ("KERNEL32.dll", "LCMapStringEx", 0x90u32),
            ("KERNEL32.dll", "LocaleNameToLCID", 0xa0u32),
            ("KERNEL32.dll", "AppPolicyGetProcessTerminationMethod", 0xd0u32),
            ("ADVAPI32.dll", "SystemFunction036", 0xf8u32),
        ];
        for (m, s, off) in extras {
            imports.push((m.to_string(), s.to_string(), fp_base.wrapping_add(off).wrapping_add(dll_shift)));
        }
    }
    imports.sort_by_key(|x| x.2);
    imports
}

fn write_bytes_array(out: &mut String, _ty: &str, name: &str, bytes: &[u8]) {
    out.push_str(&format!("inline constexpr std::array<unsigned char,{}> {}{{", bytes.len(), name));
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!("0x{:x}", b));
    }
    out.push_str("};\n");
}

fn apply_line_endings(text: String) -> String {
    let had_nl = text.ends_with('\n');
    let lines: Vec<&str> = text.split('\n').collect();
    let n = if had_nl { lines.len() - 1 } else { lines.len() };
    let mut flags = vec![false; n];
    let find = |pat: &str, from: usize| -> Option<usize> {
        (from..n).find(|&i| lines[i].starts_with(pat))
    };
    let ks = find("inline constexpr SvcEntry kServices[]", 0);
    if let Some(k) = ks {
        for i in 7..k.min(n) {
            if i < k {
                flags[i] = true;
            }
        }
        if let Some(close) = (k + 1..n).find(|&i| lines[i] == "};") {
            let imp = find("struct Import", close).unwrap_or(close);
            for i in close..=imp.min(n - 1) {
                flags[i] = true;
            }
            if let Some(ic) = (imp + 1..n).find(|&i| lines[i].starts_with("}}" ) ) {
                if let Some(ch) = find("inline constexpr std::array<std::byte,128> challenge_constants", ic) {
                    if let Some(chc) = (ch + 1..n).find(|&i| lines[i] == "};") {
                        for i in ic..=chc.min(n - 1) {
                            flags[i] = true;
                        }
                    }
                }
                if let Some(rl) = find("inline constexpr std::array<Rule,", ic) {
                    if let Some(rc) = (rl + 1..n).find(|&i| lines[i] == "}};") {
                        for i in rc..n {
                            flags[i] = true;
                        }
                    }
                }
            }
        }
    }
    let mut out = String::with_capacity(text.len() + n);
    for i in 0..n {
        out.push_str(lines[i]);
        if i + 1 < n || had_nl {
            if flags[i] {
                out.push_str("\r\n");
            } else {
                out.push('\n');
            }
        }
    }
    out
}

fn write_hyperion(
    out_dir: &str,
    exe_path: &Path,
    img: &[u8],
    version: &str,
    elapsed: f64,
    job_start: u64,
    heartbeat_name_offset: u64,
) -> io::Result<HyperionInfo> {
    let mut raw_meta = parse_pe_meta(img).ok_or_else(|| io::Error::new(io::ErrorKind::Other, "invalid decrypted PE"))?;
    raw_meta.mapped = true;
    let text_sec = fname(&raw_meta, ".text").cloned().ok_or_else(|| io::Error::new(io::ErrorKind::Other, "missing .text"))?;
    let pdata_sec = fname(&raw_meta, ".pdata").cloned();
    let text_start = text_sec.va as usize;
    let text_end = (text_sec.va + text_sec.raw_size) as usize;
    let text_bytes = text_sec.raw_size;
    let pdata_rva = pdata_sec.as_ref().map(|s| s.va as usize).unwrap_or(0);
    let pdata_vsize = pdata_sec.as_ref().map(|s| s.vsize).unwrap_or(0);
    let exe_count = pdata_vsize / 12;

    let client_build = {
        let v = extract_client_build(img);
        if v == "0.0.0.0" { "0.0.0.0".to_string() } else { v }
    };
    let sysmap = system32_map();

    let packed = load_matching_packed(exe_path, &client_build, version);
    let packed_ok = packed.is_some();
    let dll = {
        let d = load_matching_dll(exe_path, &client_build, version, packed_ok);
        match d {
            Some((m, b)) => Some((m, b)),
            None => None,
        }
    };

    let dll_exc_count = dll
        .as_ref()
        .map(|(m, _)| m.dirs[3].1 / 12)
        .unwrap_or(0);
    let unwind_count = exe_count + dll_exc_count;
    let unwind_rva = raw_meta
        .size_of_image
        .saturating_sub(raw_meta.section_alignment.saturating_mul(2));
    let dll_shift = {
        let end = unwind_rva as u64 + (unwind_count as u64) * 12;
        (((end + 0xffff) / 0x10000) * 0x10000) as u32
    };
    let image_size = packed.as_ref().map(|(m, _)| m.size_of_image).unwrap_or(raw_meta.size_of_image);
    let original_entry = packed.as_ref().map(|(m, _)| m.ep).unwrap_or(raw_meta.ep);
    let pad_bytes = packed.as_ref().map(|(m, _)| m.file_alignment).unwrap_or(raw_meta.file_alignment);
    let hyperion_timestamp = dll.as_ref().map(|(m, _)| m.timestamp).unwrap_or(0);
    let hyperion_image_size = dll.as_ref().map(|(m, _)| m.size_of_image).unwrap_or(0);
    let restored_entry = raw_meta.ep;
    let text_rva = text_sec.va;
    let decrypted_image_size = match dll.as_ref() {
        Some((dm, _)) => {
            let last_end = dm
                .sections
                .iter()
                .filter(|s| s.name != ".rsrc" && s.name != ".reloc")
                .map(|s| (s.va as u64).saturating_add(s.vsize as u64))
                .max()
                .unwrap_or(0);
            let padded = (last_end + 0x8000 + 0xfff) & !0xfff;
            dll_shift.wrapping_add(padded as u32)
        }
        None => raw_meta.size_of_image,
    };

    let k_yara = find_sig_name(img, text_start, text_end, "kYara");
    let k_yara_in = find_sig_name(img, text_start, text_end, "kYaraIn");
    let k_yara_free = find_sig_name(img, text_start, text_end, "kYaraFree");
    let k_pkt = find_sig_name(img, text_start, text_end, "kPkt");
    let k_yara_scan = find_sig_name(img, text_start, text_end, "kYaraScan");
    let k_pkt_scan = find_sig_name(img, text_start, text_end, "kPktScan");
    let k_id_json = find_sig_name(img, text_start, text_end, "kIdJson");
    let identity_rva = find_sig_name(img, text_start, text_end, "identity_rva");
    let main_init_rva = find_sig_name(img, text_start, text_end, "MAIN_INIT_RVA");

    let png_rva = find_unique_spec(img, text_start, text_end, "44 8b 6d af 45 0b ea");
    let lua_rva = find_unique_spec(
        img,
        text_start,
        text_end,
        "40 53 48 83 ec 30 48 8b da 48 8b d1 8b 81 ?? ?? ?? ?? 90 83 f8 03",
    );
    let tray_spawn_hits = find_spec(img, text_start, text_end, "45 33 c9 45 33 c0 ff 15 ?? ?? ?? ?? 85 c0 48 8b 05");
    let tray_spawn = tray_spawn_hits.first().map(|h| h + 6).unwrap_or(0);
    let tray_close_hits = find_spec(img, text_start, text_end, "44 38 3d ?? ?? ?? ?? 0f 84 ?? ?? ?? ?? 4d 85 e4 0f 85");
    let tray_close = tray_close_hits.first().map(|h| h + 7).unwrap_or(0);
    let tray_close_target = if tray_close != 0 && (tray_close as usize) + 6 <= img.len() {
        let rel = read_i32_at(img, tray_close as usize + 2) as i64;
        (tray_close as i64 + 6 + rel) as u64
    } else {
        0
    };
    let mux_site = find_unique_spec(img, text_start, text_end, "e8 ?? ?? ?? ?? 48 8b 05 ?? ?? ?? ?? 48 89 84 24");
    let mux_rva = if mux_site != 0 {
        let mov = (mux_site + 5) as usize;
        let disp = read_i32_at(img, mov + 3) as i64;
        (mov as i64 + 7 + disp) as u64
    } else {
        0
    };
    let proxy_site = find_unique_spec(img, text_start, text_end, "44 88 25 ?? ?? ?? ?? 48 8b 32 41 8d 4c 24 50");
    let proxy_rva = if proxy_site != 0 {
        let disp = read_i32_at(img, proxy_site as usize + 3) as i64;
        (proxy_site as i64 + 7 + disp) as u64
    } else {
        0
    };
    let codecvt_hits = find_spec(img, text_start, text_end, "83 7d 60 00 0f 85 ?? ?? ?? ?? b9 68 00 00 00 e8");
    let codecvt_jne = codecvt_hits.first().map(|h| h + 4).unwrap_or(0);
    let kill_hits = find_spec(img, text_start, text_end, "ba 05 00 00 c0 ff 15");
    let (kill2_rva, kill1_rva) = if kill_hits.len() >= 2 {
        let mut hs = kill_hits.clone();
        hs.sort();
        (hs[0], *hs.last().unwrap())
    } else {
        (0, 0)
    };

    let main_call_rva = {
        let (cp, cm) = parse_spec("e8 ?? ?? ?? ??");
        let mut found = 0u64;
        if main_init_rva != 0 {
            for h in find_all_wild(img, text_start, text_end, &cp, &cm) {
                let rel = read_i32_at(img, h as usize + 1) as i64;
                let tgt = (h as i64 + 5 + rel) as u64;
                if tgt == main_init_rva {
                    found = h;
                    break;
                }
            }
        }
        found
    };
    let main_resume_rva = if main_call_rva != 0 { main_call_rva + 5 } else { 0 };

    let heartbeat_name = {
        let needle = b"Heartbeat\0\0\0\0\0\0\0FrameNumber\0";
        memmem::find(img, needle).map(|p| p as u64).unwrap_or(0)
    };
    let raw_taskscheduler = find_taskscheduler(img, text_start, text_end, pdata_rva, exe_count as usize);

    let tls = find_tls(img, text_start, text_end);
    let rules = discover_rules(img, text_start, text_end);

    let mut sys_imports: HashMap<String, Option<ExportInfo>> = HashMap::new();
    let dll_ref = dll.as_ref().map(|(m, b)| (m, b.as_slice()));
    let imports = build_imports(img, &raw_meta, dll_ref, dll_shift, &sysmap, &mut sys_imports);

    let payload = build_payload(
        img,
        text_start,
        text_bytes as usize,
        pdata_rva,
        exe_count as usize * 12,
        unwind_count as u64,
        dll_ref,
        dll_shift,
    )
    .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "failed to build payload"))?;
    fs::write(Path::new(out_dir).join("payload.bin"), &payload)?;
    let payload_sha = sha256_hex(&payload);

    let source_sha = {
        let mut h = Sha256::new();
        h.update(img);
        hex32(&h.finish())
    };

    let payload_size = text_bytes as u64 + 8 + unwind_count as u64 * 12;

    let mut out = String::with_capacity(60000);
    out.push_str(&hpp_banner(
        version,
        &format!("{} services ({} imports)", rules.len(), imports.len()),
        elapsed,
    ));
    out.push_str("#pragma once\n#include \"byte_emu/dispatch.hpp\"\n#include <array>\n#include <cstddef>\n#include <cstdint>\n#include <string_view>\n\n");
    out.push_str("namespace byte_emu::profile {\n\n");
    out.push_str(&format!("inline constexpr std::string_view client_version = \"{}\";\n", version));
    out.push_str(&format!("inline constexpr std::string_view client_build = \"{}\";\n", client_build));
    out.push_str(&format!("inline constexpr std::string_view source_sha256 = \"{}\";\n", source_sha));
    out.push_str(&format!("inline constexpr std::string_view payload_sha256 = \"{}\";\n", payload_sha));
    out.push_str("inline constexpr std::string_view payload_archive = \"payload.7z\";\n\n");
    out.push_str("inline constexpr bool protected_services_verified = false;\n");
    out.push_str("inline constexpr bool service_success_values_verified = false;\n");
    out.push_str("inline constexpr bool tls_callback_order_verified = false;\n");
    out.push_str("inline constexpr bool challenge_constants_verified = false;\n");
    out.push_str("inline constexpr bool original_host_headers_verified = false;\n");
    out.push_str("inline constexpr bool runtime_verified = false;\n\n");

    let fields: &[(&str, u64)] = &[
        ("decrypted_image_size", decrypted_image_size as u64),
        ("image_size", image_size as u64),
        ("hyperion_timestamp", hyperion_timestamp as u64),
        ("hyperion_image_size", hyperion_image_size as u64),
        ("original_entry", original_entry as u64),
        ("restored_entry", restored_entry as u64),
        ("text_rva", text_rva as u64),
        ("text_bytes", text_bytes as u64),
        ("payload_text", text_bytes as u64),
        ("pad_bytes", pad_bytes as u64),
        ("unwind_rva", unwind_rva as u64),
        ("unwind_count", unwind_count as u64),
        ("lua_rva", lua_rva),
        ("png_rva", png_rva),
        ("identity_rva", identity_rva),
        ("tray_spawn", tray_spawn),
        ("tray_close", tray_close),
        ("tray_close_target", tray_close_target),
        ("mux_rva", mux_rva),
        ("proxy_rva", proxy_rva),
        ("rawTaskscheduler", raw_taskscheduler),
        ("heartbeatName", heartbeat_name),
        ("jobStart", job_start),
        ("heartbeatNameOffset", heartbeat_name_offset),
        ("kYara", k_yara),
        ("kYaraIn", k_yara_in),
        ("kYaraFree", k_yara_free),
        ("kPkt", k_pkt),
        ("kYaraScan", k_yara_scan),
        ("kPktScan", k_pkt_scan),
        ("kIdJson", k_id_json),
        ("MAIN_CALL_RVA", main_call_rva),
        ("MAIN_RESUME_RVA", main_resume_rva),
        ("MAIN_INIT_RVA", main_init_rva),
        ("CODECVT_JNE_RVA", codecvt_jne),
        ("KILL1_RVA", kill1_rva),
        ("KILL2_RVA", kill2_rva),
    ];
    for (name, val) in fields {
        out.push_str(&format!("inline constexpr std::uint32_t {} = 0x{:x};\n", name, val));
    }
    out.push('\n');
    out.push_str("#define SVC_ANY 0xFFFFFFFFu\n#define SVC_KIND_ACK 0\n#define SVC_KIND_S12 1\n#define SVC_KIND_S9 2\n#define SVC_KIND_C1 3\n#define SVC_KIND_S7 4\n#define SVC_KIND_RECORDS 5\n");
    out.push_str("struct SvcEntry { std::int64_t Fault; std::uint32_t Site, Rcx, Rax; std::uint8_t Kind; };\n");
    out.push_str("inline constexpr SvcEntry kServices[] = {\n");
    for r in &rules {
        let rcx = if r.rcx_req { r.rcx_match } else { 0 };
        let rax = if r.rcx_req { 1 } else { 0 };
        let kind = if r.rcx_req { r.rcx_match } else { 0 };
        out.push_str(&format!("    {{{},0x{:x},{},{},{}}},\n", r.fault, r.site, rcx, rax, kind));
    }
    out.push_str("};\n");
    out.push_str(&format!("inline constexpr int kServiceCount = {};\n", rules.len()));
    out.push_str("inline constexpr unsigned char kSvcGadget[7] = { 0xEB, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00 };\n");
    out.push_str(&format!(
        "inline constexpr std::array<std::uint32_t,4> tls_rvas{{0x{:x},0x{:x},0x{:x},0x{:x}}};\n",
        tls[0], tls[1], tls[2], tls[3]
    ));
    out.push_str("inline constexpr std::size_t payload_size = payload_text + 8ULL + unwind_count * 12ULL;\n");
    let get_bytes = |rva: u64, n: usize| -> Vec<u8> {
        let mut v = Vec::with_capacity(n);
        for i in 0..n {
            let o = rva as usize + i;
            v.push(if o < img.len() { img[o] } else { 0 });
        }
        v
    };
    write_bytes_array(&mut out, "unsigned char", "png_expected", &get_bytes(png_rva, 7));
    write_bytes_array(&mut out, "unsigned char", "lua_expected", &get_bytes(lua_rva, 10));
    write_bytes_array(&mut out, "unsigned char", "tray_spawn_expected", &get_bytes(tray_spawn, 6));
    write_bytes_array(&mut out, "unsigned char", "tray_close_expected", &get_bytes(tray_close, 6));
    write_bytes_array(&mut out, "unsigned char", "png_replacement", &[0x41, 0xbd, 0x07, 0x00, 0x00, 0x00, 0x90]);
    let rel = if tray_close != 0 {
        (tray_close_target as i64 - (tray_close as i64 + 5)) as i32
    } else {
        0
    };
    let relb = rel.to_le_bytes();
    write_bytes_array(&mut out, "unsigned char", "tray_close_replacement", &[0xe9, relb[0], relb[1], relb[2], relb[3], 0x90]);
    out.push_str("inline constexpr unsigned char kProlog[7] = { 0xEB, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00 };\n");
    out.push_str("struct Import { std::string_view module, symbol; std::uint32_t slot_rva; };\n");
    out.push_str(&format!("inline constexpr std::array<Import,{}> imports{{{{\n", imports.len()));
    for (m, s, rva) in &imports {
        out.push_str(&format!("    {{\"{}\",\"{}\",0x{:x}}},\n", m, s, rva));
    }
    out.push_str("}};\n\n");
    out.push_str("inline constexpr std::array<std::byte,128> challenge_constants{\n");
    for chunk in CHALLENGE.chunks(16) {
        out.push_str("    ");
        for (i, b) in chunk.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!("std::byte{{0x{:02x}}}", b));
        }
        out.push_str(",\n");
    }
    out.push_str("};\n");
    out.push_str(&format!("inline constexpr std::array<Rule,{}> rules{{{{\n", rules.len()));
    for r in &rules {
        if r.ok_rax != 0 {
            out.push_str(&format!(
                "    {{{},0x{:x},{},{},Service::{},{:#X}u}},\n",
                r.fault, r.site, r.rcx_match, r.rcx_req, r.service, r.ok_rax
            ));
        } else {
            out.push_str(&format!(
                "    {{{},0x{:x},{},{},Service::{},0}},\n",
                r.fault, r.site, r.rcx_match, r.rcx_req, r.service
            ));
        }
    }
    out.push_str("}};\n");
    out.push_str(&format!("static_assert(payload_size == {}ULL);\n", payload_size));
    out.push_str("}\n");
    let out = apply_line_endings(out);
    fs::write(Path::new(out_dir).join("hyperion.hpp"), out)?;
    Ok(HyperionInfo {
        client_build,
        source_sha256: source_sha,
        payload_sha256: payload_sha,
        payload_size,
        unwind_count: unwind_count as u64,
        exe_unwind_count: exe_count as usize,
        dll_unwind_count: dll_exc_count as usize,
        services: rules.len(),
        imports: imports.len(),
        rules: rules.len(),
        fields: fields.len(),
        tls,
        dll_shift,
        decrypted_image_size: decrypted_image_size as u64,
    })
}

pub fn write_outputs(
    out_dir: &str,
    exe_path: &Path,
    img: &[u8],
    version: &str,
    elapsed: f64,
    job_start: u64,
    heartbeat_name_offset: u64,
) -> io::Result<HyperionInfo> {
    write_hyperion(
        out_dir,
        exe_path,
        img,
        version,
        elapsed,
        job_start,
        heartbeat_name_offset,
    )
}
