#![allow(dead_code)]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct Profile {
    pub build: String,
    pub client_build: String,
    pub image_len: u64,
    pub code_lo: u64,
    pub code_hi: u64,
    pub rva: Vec<(String, u64)>,
    pub lay: Vec<(String, u64)>,
}

pub fn sanitize_key(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

pub fn default_dir() -> PathBuf {
    if let Ok(d) = std::env::var("OREO_PROFILE_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("oreo_profiles")))
        .unwrap_or_else(|| PathBuf::from("oreo_profiles"))
}

impl Profile {
    pub fn file_name(&self) -> String {
        format!(
            "{}__{}__{:x}.profile",
            sanitize_key(&self.build),
            sanitize_key(&self.client_build),
            self.image_len
        )
    }

    pub fn is_exact(&self, build: &str, client_build: &str, image_len: u64) -> bool {
        self.build == build && self.client_build == client_build && self.image_len == image_len
    }

    pub fn parse(text: &str) -> Option<Profile> {
        let mut p = Profile::default();
        let mut saw_header = false;
        for raw in text.lines() {
            let line = raw.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "OREO_PROFILE_V1" {
                saw_header = true;
                continue;
            }
            let mut it = line.splitn(3, '\t');
            let tag = it.next()?;
            match tag {
                "build" => p.build = it.next()?.to_string(),
                "client_build" => p.client_build = it.next()?.to_string(),
                "image_len" => p.image_len = it.next()?.parse().ok()?,
                "code_lo" => p.code_lo = u64::from_str_radix(it.next()?.trim_start_matches("0x"), 16).ok()?,
                "code_hi" => p.code_hi = u64::from_str_radix(it.next()?.trim_start_matches("0x"), 16).ok()?,
                "R" => {
                    let qual = it.next()?.to_string();
                    let val = it.next()?.parse::<u64>().ok()?;
                    if val != 0 {
                        p.rva.push((qual, val));
                    }
                }
                "L" => {
                    let qual = it.next()?.to_string();
                    let val = it.next()?.parse::<u64>().ok()?;
                    p.lay.push((qual, val));
                }
                _ => {}
            }
        }
        if !saw_header {
            return None;
        }
        Some(p)
    }

    pub fn serialize(&self) -> String {
        let mut out = String::new();
        out.push_str("OREO_PROFILE_V1\n");
        out.push_str(&format!("build\t{}\n", self.build));
        out.push_str(&format!("client_build\t{}\n", self.client_build));
        out.push_str(&format!("image_len\t{}\n", self.image_len));
        out.push_str(&format!("code_lo\t0x{:x}\n", self.code_lo));
        out.push_str(&format!("code_hi\t0x{:x}\n", self.code_hi));
        for (q, v) in &self.rva {
            if *v != 0 {
                out.push_str(&format!("R\t{}\t{}\n", q, v));
            }
        }
        for (q, v) in &self.lay {
            out.push_str(&format!("L\t{}\t{}\n", q, v));
        }
        out
    }

    pub fn save(&self, dir: &Path) -> io::Result<PathBuf> {
        fs::create_dir_all(dir)?;
        let path = dir.join(self.file_name());
        fs::write(&path, self.serialize())?;
        Ok(path)
    }

    pub fn get_rva(&self, qual: &str) -> Option<u64> {
        self.rva
            .iter()
            .find(|(q, _)| q == qual)
            .map(|(_, v)| *v)
    }

    pub fn get_lay(&self, qual: &str) -> Option<u64> {
        self.lay
            .iter()
            .find(|(q, _)| q == qual)
            .map(|(_, v)| *v)
    }
}

pub fn load_all(dir: &Path) -> Vec<Profile> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(dir) {
        Ok(v) => v,
        Err(_) => return out,
    };
    for ent in rd.flatten() {
        let path = ent.path();
        if path.extension().and_then(|s| s.to_str()) != Some("profile") {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&path) {
            if let Some(p) = Profile::parse(&text) {
                out.push(p);
            }
        }
    }
    out
}

fn version_parts(s: &str) -> Option<Vec<u64>> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 8 {
        return None;
    }
    let mut out = Vec::with_capacity(parts.len());
    for p in parts {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        out.push(p.parse::<u64>().ok()?);
    }
    Some(out)
}

fn version_distance(a: &str, b: &str) -> u128 {
    let pa = match version_parts(a) {
        Some(v) => v,
        None => return u128::MAX,
    };
    let pb = match version_parts(b) {
        Some(v) => v,
        None => return u128::MAX,
    };
    let n = pa.len().max(pb.len()).max(4);
    let mut d = 0u128;
    for i in 0..n {
        let x = *pa.get(i).unwrap_or(&0) as u128;
        let y = *pb.get(i).unwrap_or(&0) as u128;
        let diff = x.abs_diff(y);
        let weight = match i {
            0 => 1_000_000_000_000u128,
            1 => 1_000_000_000u128,
            2 => 1_000_000u128,
            3 => 1_000u128,
            _ => 1u128,
        };
        d = d.saturating_add(diff.saturating_mul(weight));
    }
    d
}

pub fn distance(p: &Profile, _build: &str, client_build: &str, image_len: u64) -> (u128, u64) {
    let vd = if p.client_build == client_build {
        0
    } else {
        version_distance(&p.client_build, client_build)
    };
    let len_diff = p.image_len.abs_diff(image_len);
    (vd, len_diff)
}

pub fn nearest(dir: &Path, build: &str, client_build: &str, image_len: u64) -> Option<(Profile, bool)> {
    let all = load_all(dir);
    if all.is_empty() {
        return None;
    }
    let mut best: Option<(Profile, bool, (u128, u64))> = None;
    for p in all {
        let exact = p.is_exact(build, client_build, image_len);
        let d = if exact {
            (0, 0)
        } else {
            let (mut vd, len_diff) = distance(&p, build, client_build, image_len);
            if p.build == build && vd == u128::MAX {
                vd = 0;
            }
            (vd, len_diff)
        };
        let better = match &best {
            None => true,
            Some((_, _, bd)) => d < *bd,
        };
        if better {
            best = Some((p, exact, d));
        }
    }
    best.map(|(p, exact, _)| (p, exact))
}
