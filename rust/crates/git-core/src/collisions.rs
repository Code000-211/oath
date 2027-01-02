//! Cross-platform path safety, collision detection, symlink-tree validation,
//! and Git ref-name validation.
//!
//! Exact behavioral port of `internal/gitplumb/collisions.go`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;

/// Maximum symlink indirection hops allowed during tree-wide validation.
pub const MAX_SYMLINK_HOPS: usize = 40;

const MAX_SYMLINK_EXPANSION_SEGMENTS: usize = 4096;

/// Error returned by [`validate_symlink_tree`] when a symlink or symlink chain
/// escapes the checkout root, exceeds [`MAX_SYMLINK_HOPS`], or exceeds the
/// expansion length cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymlinkTreeError {
    pub bad_path: String,
    pub bad_target: String,
    pub detail: String,
}

impl fmt::Display for SymlinkTreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {:?} -> {:?}",
            self.detail, self.bad_path, self.bad_target
        )
    }
}

impl std::error::Error for SymlinkTreeError {}

/// Reports whether raw path bytes are empty, invalid UTF-8, absolute, contain NUL,
/// contain Windows drive letters or backslashes, or have `"."` / `".."` / empty segments.
pub fn is_escaping_rel_path_bytes(raw_path: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(raw_path) else {
        return true;
    };
    is_escaping_rel_path(s)
}

/// Reports whether `raw_path` is empty, absolute, contains NUL,
/// Windows drive letters or backslashes, or has `"."` / `".."` / empty segments.
pub fn is_escaping_rel_path(raw_path: &str) -> bool {
    if raw_path.is_empty() {
        return true;
    }
    if raw_path.as_bytes().contains(&0) {
        return true;
    }
    if raw_path.starts_with('/') || raw_path.starts_with('\\') {
        return true;
    }
    if raw_path.contains('\\') {
        return true;
    }
    if has_drive_letter(raw_path) {
        return true;
    }
    for seg in raw_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return true;
        }
    }
    false
}

/// Reports whether a symlink target at `rel_path` escapes the checkout root
/// or targets an absolute/drive/UNC location.
pub fn is_escaping_symlink_target(rel_path: &str, target: &str) -> bool {
    if target.is_empty() {
        return true;
    }
    if target.as_bytes().contains(&0) {
        return true;
    }
    if target.starts_with('/') || target.starts_with('\\') {
        return true;
    }
    if has_drive_letter(target) {
        return true;
    }
    // Reject backslashes in symlink targets to avoid cross-platform traversal differences.
    if target.contains('\\') {
        return true;
    }

    let base_dir = path_dir(rel_path);
    let mut stack: Vec<&str> = Vec::new();
    if !base_dir.is_empty() {
        for seg in base_dir.split('/') {
            if !seg.is_empty() && seg != "." {
                stack.push(seg);
            }
        }
    }
    for seg in target.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if stack.is_empty() {
                    return true;
                }
                stack.pop();
            }
            _ => stack.push(seg),
        }
    }
    false
}

/// Performs tree-wide component-by-component iterative symlink resolution across
/// all symlinks in a tree or archive (max 40 hops, cycle detection, escaping-root rejection).
pub fn validate_symlink_tree(
    symlinks: &BTreeMap<String, String>,
) -> Result<(), SymlinkTreeError> {
    if symlinks.is_empty() {
        return Ok(());
    }

    let mut by_fold: HashMap<String, &str> = HashMap::with_capacity(symlinks.len());
    for (p, tgt) in symlinks {
        by_fold.insert(canonical_collision_key(p), tgt.as_str());
        if is_escaping_symlink_target(p, tgt) {
            return Err(SymlinkTreeError {
                bad_path: p.clone(),
                bad_target: tgt.clone(),
                detail: "escaping symlink target".to_string(),
            });
        }
    }

    for (start_path, start_target) in symlinks {
        let mut cur: Vec<&str> = Vec::new();
        let base_dir = path_dir(start_path);
        if !base_dir.is_empty() {
            for seg in base_dir.split('/') {
                if !seg.is_empty() && seg != "." {
                    cur.push(seg);
                }
            }
        }
        let mut rem: VecDeque<&str> = start_target
            .split('/')
            .filter(|seg| !seg.is_empty() && *seg != ".")
            .collect();

        let mut hops: usize = 0;
        while let Some(seg) = rem.pop_front() {
            match seg {
                "" | "." => continue,
                ".." => {
                    if cur.is_empty() {
                        return Err(SymlinkTreeError {
                            bad_path: start_path.clone(),
                            bad_target: start_target.clone(),
                            detail: "chained symlink escapes repository root".to_string(),
                        });
                    }
                    cur.pop();
                }
                _ => {
                    cur.push(seg);
                    let cand = cur.join("/");
                    if let Some(&tgt) = by_fold.get(&canonical_collision_key(&cand)) {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(SymlinkTreeError {
                                bad_path: start_path.clone(),
                                bad_target: start_target.clone(),
                                detail: "symlink chain exceeded maximum hop limit (cycle or excessive depth)".to_string(),
                            });
                        }
                        if is_escaping_symlink_target(&cand, tgt) {
                            return Err(SymlinkTreeError {
                                bad_path: start_path.clone(),
                                bad_target: start_target.clone(),
                                detail: "chained symlink references escaping target".to_string(),
                            });
                        }
                        cur.pop();
                        let t_segs: Vec<&str> = tgt
                            .split('/')
                            .filter(|ts| !ts.is_empty() && *ts != ".")
                            .collect();
                        if t_segs.len() + rem.len() > MAX_SYMLINK_EXPANSION_SEGMENTS {
                            return Err(SymlinkTreeError {
                                bad_path: start_path.clone(),
                                bad_target: start_target.clone(),
                                detail: "symlink expansion exceeded maximum path length"
                                    .to_string(),
                            });
                        }
                        for ts in t_segs.into_iter().rev() {
                            rem.push_front(ts);
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

/// Normalizes a path for cross-platform case-folding, Windows trailing dot/space
/// equivalence, and Unicode NFC/NFD collision detection using pure stdlib.
pub fn canonical_collision_key(raw_path: &str) -> String {
    let norm = trim_trailing_dots_spaces_path(raw_path);
    let nfd = to_nfd(&norm);
    let mut out = String::with_capacity(nfd.len());
    for ch in nfd.chars() {
        match ch {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ς' => out.push('σ'),
            _ => {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}

/// Checks `r` against `git-check-ref-format` rules (at least two slash-separated
/// components, no control chars, no `".."`, no `"@{"`, no `".lock"` suffix,
/// no leading/trailing `"."` or `"/"`, no `"//"`, no spaces or `~^:?*[\`).
pub fn is_valid_git_ref_name(r: &str) -> bool {
    if r.is_empty() {
        return false;
    }
    if r.starts_with('/') || r.ends_with('/') || r.ends_with('.') {
        return false;
    }
    if r.contains("//") || r.contains("..") || r.contains("@{") || r == "@" {
        return false;
    }
    for &b in r.as_bytes() {
        if b <= 0x20 || b == 0x7f {
            return false;
        }
        if matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\') {
            return false;
        }
    }
    let parts: Vec<&str> = r.split('/').collect();
    if parts.len() < 2 {
        return false;
    }
    for seg in parts {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        if seg.starts_with('.') || seg.ends_with('.') {
            return false;
        }
        if seg.to_ascii_lowercase().ends_with(".lock") {
            return false;
        }
    }
    true
}

/// Matches Go's `path.Dir(relPath)` for relative slash-delimited paths,
/// returning `""` when there is no parent directory component.
fn path_dir(rel_path: &str) -> &str {
    match rel_path.rfind('/') {
        Some(0) | None => "",
        Some(idx) => &rel_path[..idx],
    }
}

fn trim_trailing_dots_spaces_path(raw_path: &str) -> String {
    raw_path
        .split('/')
        .map(|seg| seg.trim_end_matches(['.', ' ']))
        .collect::<Vec<_>>()
        .join("/")
}

fn has_drive_letter(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Decomposes common precomposed Unicode characters (Latin-1, Latin Ext-A,
/// Hangul syllables, and common combining marks) and orders consecutive combining
/// marks by canonical combining class (CCC).
fn to_nfd(s: &str) -> String {
    let mut chars: Vec<char> = Vec::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if (0xAC00..=0xD7A3).contains(&code) {
            // Algorithmic Hangul syllable decomposition (Unicode §3.12).
            let s_index = code - 0xAC00;
            let l = 0x1100 + s_index / 588;
            let v = 0x1161 + (s_index % 588) / 28;
            let t = s_index % 28;
            if let Some(lc) = char::from_u32(l) {
                chars.push(lc);
            }
            if let Some(vc) = char::from_u32(v) {
                chars.push(vc);
            }
            if t > 0
                && let Some(tc) = char::from_u32(0x11A7 + t)
            {
                chars.push(tc);
            }
            continue;
        }
        if let Some(dec) = latin_decomp(ch) {
            chars.extend_from_slice(dec);
            continue;
        }
        chars.push(ch);
    }

    // Canonical ordering of combining marks (insertion sort by CCC).
    for i in 1..chars.len() {
        let cc = combining_class(chars[i]);
        if cc == 0 {
            continue;
        }
        let mut j = i;
        while j > 0 && combining_class(chars[j - 1]) > cc {
            chars.swap(j - 1, j);
            j -= 1;
        }
    }
    chars.into_iter().collect()
}

fn combining_class(r: char) -> u8 {
    match r as u32 {
        0x0327 | 0x0328 => 202, // cedilla, ogonek
        0x031B => 216,          // horn
        0x0323 | 0x0324 | 0x0325 | 0x0326 | 0x0331 | 0x0332 => 220, // dot/ring/comma/macron/line below
        0x0300 | 0x0301 | 0x0302 | 0x0303 | 0x0304 | 0x0306 | 0x0307 | 0x0308 | 0x0309
        | 0x030A | 0x030B | 0x030C | 0x030F | 0x0311 | 0x0313 | 0x0314 | 0x0342 => 230,
        0x0300..=0x036F => 230,
        _ => 0,
    }
}

/// Latin-1 Supplement (U+00C0..U+00FF), Latin Extended-A (U+0100..U+017F),
/// and common combining-below / Angstrom precomposed decompositions.
fn latin_decomp(r: char) -> Option<&'static [char]> {
    let slice: &'static [char] = match r as u32 {
        // Uppercase Latin-1
        0x00C0 => &['A', '\u{0300}'],
        0x00C1 => &['A', '\u{0301}'],
        0x00C2 => &['A', '\u{0302}'],
        0x00C3 => &['A', '\u{0303}'],
        0x00C4 => &['A', '\u{0308}'],
        0x00C5 => &['A', '\u{030A}'],
        0x00C7 => &['C', '\u{0327}'],
        0x00C8 => &['E', '\u{0300}'],
        0x00C9 => &['E', '\u{0301}'],
        0x00CA => &['E', '\u{0302}'],
        0x00CB => &['E', '\u{0308}'],
        0x00CC => &['I', '\u{0300}'],
        0x00CD => &['I', '\u{0301}'],
        0x00CE => &['I', '\u{0302}'],
        0x00CF => &['I', '\u{0308}'],
        0x00D1 => &['N', '\u{0303}'],
        0x00D2 => &['O', '\u{0300}'],
        0x00D3 => &['O', '\u{0301}'],
        0x00D4 => &['O', '\u{0302}'],
        0x00D5 => &['O', '\u{0303}'],
        0x00D6 => &['O', '\u{0308}'],
        0x00D9 => &['U', '\u{0300}'],
        0x00DA => &['U', '\u{0301}'],
        0x00DB => &['U', '\u{0302}'],
        0x00DC => &['U', '\u{0308}'],
        0x00DD => &['Y', '\u{0301}'],
        // Lowercase Latin-1
        0x00E0 => &['a', '\u{0300}'],
        0x00E1 => &['a', '\u{0301}'],
        0x00E2 => &['a', '\u{0302}'],
        0x00E3 => &['a', '\u{0303}'],
        0x00E4 => &['a', '\u{0308}'],
        0x00E5 => &['a', '\u{030A}'],
        0x00E7 => &['c', '\u{0327}'],
        0x00E8 => &['e', '\u{0300}'],
        0x00E9 => &['e', '\u{0301}'],
        0x00EA => &['e', '\u{0302}'],
        0x00EB => &['e', '\u{0308}'],
        0x00EC => &['i', '\u{0300}'],
        0x00ED => &['i', '\u{0301}'],
        0x00EE => &['i', '\u{0302}'],
        0x00EF => &['i', '\u{0308}'],
        0x00F1 => &['n', '\u{0303}'],
        0x00F2 => &['o', '\u{0300}'],
        0x00F3 => &['o', '\u{0301}'],
        0x00F4 => &['o', '\u{0302}'],
        0x00F5 => &['o', '\u{0303}'],
        0x00F6 => &['o', '\u{0308}'],
        0x00F9 => &['u', '\u{0300}'],
        0x00FA => &['u', '\u{0301}'],
        0x00FB => &['u', '\u{0302}'],
        0x00FC => &['u', '\u{0308}'],
        0x00FD => &['y', '\u{0301}'],
        0x00FF => &['y', '\u{0308}'],
        // Latin Extended-A
        0x0100 => &['A', '\u{0304}'],
        0x0101 => &['a', '\u{0304}'],
        0x0102 => &['A', '\u{0306}'],
        0x0103 => &['a', '\u{0306}'],
        0x0104 => &['A', '\u{0328}'],
        0x0105 => &['a', '\u{0328}'],
        0x0106 => &['C', '\u{0301}'],
        0x0107 => &['c', '\u{0301}'],
        0x0108 => &['C', '\u{0302}'],
        0x0109 => &['c', '\u{0302}'],
        0x010A => &['C', '\u{0307}'],
        0x010B => &['c', '\u{0307}'],
        0x010C => &['C', '\u{030C}'],
        0x010D => &['c', '\u{030C}'],
        0x010E => &['D', '\u{030C}'],
        0x010F => &['d', '\u{030C}'],
        0x0112 => &['E', '\u{0304}'],
        0x0113 => &['e', '\u{0304}'],
        0x0114 => &['E', '\u{0306}'],
        0x0115 => &['e', '\u{0306}'],
        0x0116 => &['E', '\u{0307}'],
        0x0117 => &['e', '\u{0307}'],
        0x0118 => &['E', '\u{0328}'],
        0x0119 => &['e', '\u{0328}'],
        0x011A => &['E', '\u{030C}'],
        0x011B => &['e', '\u{030C}'],
        0x011C => &['G', '\u{0302}'],
        0x011D => &['g', '\u{0302}'],
        0x011E => &['G', '\u{0306}'],
        0x011F => &['g', '\u{0306}'],
        0x0120 => &['G', '\u{0307}'],
        0x0121 => &['g', '\u{0307}'],
        0x0122 => &['G', '\u{0327}'],
        0x0123 => &['g', '\u{0327}'],
        0x0124 => &['H', '\u{0302}'],
        0x0125 => &['h', '\u{0302}'],
        0x0128 => &['I', '\u{0303}'],
        0x0129 => &['i', '\u{0303}'],
        0x012A => &['I', '\u{0304}'],
        0x012B => &['i', '\u{0304}'],
        0x012C => &['I', '\u{0306}'],
        0x012D => &['i', '\u{0306}'],
        0x012E => &['I', '\u{0328}'],
        0x012F => &['i', '\u{0328}'],
        0x0130 => &['I', '\u{0307}'],
        0x0134 => &['J', '\u{0302}'],
        0x0135 => &['j', '\u{0302}'],
        0x0136 => &['K', '\u{0327}'],
        0x0137 => &['k', '\u{0327}'],
        0x0139 => &['L', '\u{0301}'],
        0x013A => &['l', '\u{0301}'],
        0x013B => &['L', '\u{0327}'],
        0x013C => &['l', '\u{0327}'],
        0x013D => &['L', '\u{030C}'],
        0x013E => &['l', '\u{030C}'],
        0x0143 => &['N', '\u{0301}'],
        0x0144 => &['n', '\u{0301}'],
        0x0145 => &['N', '\u{0327}'],
        0x0146 => &['n', '\u{0327}'],
        0x0147 => &['N', '\u{030C}'],
        0x0148 => &['n', '\u{030C}'],
        0x014C => &['O', '\u{0304}'],
        0x014D => &['o', '\u{0304}'],
        0x014E => &['O', '\u{0306}'],
        0x014F => &['o', '\u{0306}'],
        0x0150 => &['O', '\u{030B}'],
        0x0151 => &['o', '\u{030B}'],
        0x0154 => &['R', '\u{0301}'],
        0x0155 => &['r', '\u{0301}'],
        0x0156 => &['R', '\u{0327}'],
        0x0157 => &['r', '\u{0327}'],
        0x0158 => &['R', '\u{030C}'],
        0x0159 => &['r', '\u{030C}'],
        0x015A => &['S', '\u{0301}'],
        0x015B => &['s', '\u{0301}'],
        0x015C => &['S', '\u{0302}'],
        0x015D => &['s', '\u{0302}'],
        0x015E => &['S', '\u{0327}'],
        0x015F => &['s', '\u{0327}'],
        0x0160 => &['S', '\u{030C}'],
        0x0161 => &['s', '\u{030C}'],
        0x0162 => &['T', '\u{0327}'],
        0x0163 => &['t', '\u{0327}'],
        0x0164 => &['T', '\u{030C}'],
        0x0165 => &['t', '\u{030C}'],
        0x0168 => &['U', '\u{0303}'],
        0x0169 => &['u', '\u{0303}'],
        0x016A => &['U', '\u{0304}'],
        0x016B => &['u', '\u{0304}'],
        0x016C => &['U', '\u{0306}'],
        0x016D => &['u', '\u{0306}'],
        0x016E => &['U', '\u{030A}'],
        0x016F => &['u', '\u{030A}'],
        0x0170 => &['U', '\u{030B}'],
        0x0171 => &['u', '\u{030B}'],
        0x0172 => &['U', '\u{0328}'],
        0x0173 => &['u', '\u{0328}'],
        0x0174 => &['W', '\u{0302}'],
        0x0175 => &['w', '\u{0302}'],
        0x0176 => &['Y', '\u{0302}'],
        0x0177 => &['y', '\u{0302}'],
        0x0178 => &['Y', '\u{0308}'],
        0x0179 => &['Z', '\u{0301}'],
        0x017A => &['z', '\u{0301}'],
        0x017B => &['Z', '\u{0307}'],
        0x017C => &['z', '\u{0307}'],
        0x017D => &['Z', '\u{030C}'],
        0x017E => &['z', '\u{030C}'],
        // Common combining-below / extended
        0x1E0C => &['D', '\u{0323}'],
        0x1E0D => &['d', '\u{0323}'],
        0x1E24 => &['H', '\u{0323}'],
        0x1E25 => &['h', '\u{0323}'],
        0x1E62 => &['S', '\u{0323}'],
        0x1E63 => &['s', '\u{0323}'],
        0x1EB8 => &['E', '\u{0323}'],
        0x1EB9 => &['e', '\u{0323}'],
        0x1EBF => &['e', '\u{0302}', '\u{0301}'],
        0x1EC7 => &['e', '\u{0302}', '\u{0323}'],
        0x212B => &['A', '\u{030A}'], // Angstrom sign -> A + ring above
        _ => return None,
    };
    Some(slice)
}
