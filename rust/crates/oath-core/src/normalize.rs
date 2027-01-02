//! Path normalization, cross-platform collision folding, and iterative symlink resolution
//! matching `internal/policy/normalize.go` exactly.

use std::collections::{HashMap, HashSet};

pub const MAX_SYMLINK_HOPS: usize = 40;

/// Returns true for empty, NUL-containing, control-char, absolute, backslash,
/// drive-letter, UNC, double-slash, or `.`/`..` segment paths.
pub fn is_ambiguous_or_escaping_path(rel_path: &str) -> bool {
    if rel_path.is_empty() {
        return true;
    }
    if rel_path.as_bytes().contains(&0) {
        return true;
    }
    if rel_path.starts_with('/') || rel_path.starts_with('\\') {
        return true;
    }
    if rel_path.contains('\\') {
        return true;
    }
    if has_drive_letter(rel_path) {
        return true;
    }
    for ch in rel_path.chars() {
        if (ch as u32) < 0x20 || (ch as u32) == 0x7f {
            return true;
        }
    }
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return true;
        }
    }
    false
}

/// Checks whether a symlink target at `rel_path` escapes the repository root.
pub fn is_escaping_symlink_target(rel_path: &str, target: &str) -> bool {
    if target.is_empty() || target.as_bytes().contains(&0) {
        return true;
    }
    if target.starts_with('/') || target.starts_with('\\') {
        return true;
    }
    if target.contains('\\') || has_drive_letter(target) {
        return true;
    }
    let base_dir = posix_path_dir(rel_path);
    let mut stack: Vec<&str> = Vec::new();
    if !base_dir.is_empty() && base_dir != "." {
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

/// Iteratively resolves `rel_path -> target` against known symlinks from the diff
/// (`diff_symlinks`) and existing symlink paths in the manifest (`manifest_symlinks`).
///
/// Rejects cycles, >40 hops, repo-root escapes, >4096 expanded segments, and ANY
/// traversal through an existing symlink in the manifest whose target is unknown.
pub fn resolve_policy_symlink_target(
    rel_path: &str,
    target: &str,
    diff_symlinks: &HashMap<String, String>,
    manifest_symlinks: &HashSet<String>,
) -> Result<String, &'static str> {
    if is_escaping_symlink_target(rel_path, target) {
        return Err("escaping symlink target");
    }
    let mut cur: Vec<String> = Vec::new();
    let base_dir = posix_path_dir(rel_path);
    if !base_dir.is_empty() && base_dir != "." {
        for seg in base_dir.split('/') {
            if !seg.is_empty() && seg != "." {
                cur.push(seg.to_string());
            }
        }
    }
    let mut rem: Vec<String> = target
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .map(ToString::to_string)
        .collect();

    let mut hops: usize = 0;
    while !rem.is_empty() {
        let seg = rem.remove(0);
        match seg.as_str() {
            "" | "." => continue,
            ".." => {
                if cur.is_empty() {
                    return Err("chained symlink escapes repository root");
                }
                cur.pop();
            }
            _ => {
                cur.push(seg);
                let cand = cur.join("/");
                let cand_key = canonical_fold_key(&cand);
                if let Some(tgt) = diff_symlinks.get(&cand_key) {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err("symlink chain exceeded maximum hop limit");
                    }
                    if is_escaping_symlink_target(&cand, tgt) {
                        return Err("chained symlink references escaping target");
                    }
                    cur.pop();
                    let mut next: Vec<String> = tgt
                        .split('/')
                        .filter(|ts| !ts.is_empty() && *ts != ".")
                        .map(ToString::to_string)
                        .collect();
                    next.append(&mut rem);
                    if next.len() > 4096 {
                        return Err("symlink expansion exceeded maximum path length");
                    }
                    rem = next;
                } else if manifest_symlinks.contains(&cand_key) {
                    return Err("symlink traverses existing manifest symlink");
                }
            }
        }
    }
    Ok(cur.join("/"))
}

pub fn posix_path_dir(p: &str) -> &str {
    match p.rfind('/') {
        Some(0) => "/",
        Some(idx) => &p[..idx],
        None => ".",
    }
}

pub fn posix_path_base(p: &str) -> &str {
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return if p.is_empty() { "." } else { "/" };
    }
    match trimmed.rfind('/') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}

pub fn trim_trailing_dots_spaces_path(raw_path: &str) -> String {
    raw_path
        .split('/')
        .map(|seg| seg.trim_end_matches(['.', ' ']))
        .collect::<Vec<_>>()
        .join("/")
}

pub fn has_drive_letter(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Produces a case-folded, trailing dot/space-normalized, Unicode NFD-normalized key
/// matching Go's `canonicalFoldKey` in `internal/policy/normalize.go`.
pub fn canonical_fold_key(s: &str) -> String {
    let norm = trim_trailing_dots_spaces_path(s);
    let nfd = to_nfd(&norm);
    let mut out = String::with_capacity(nfd.len());
    for ch in nfd.chars() {
        match ch {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ς' => out.push('σ'),
            other => {
                for lc in other.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}

/// Exact port of Go's `toNFD` (Hangul syllable decomposition, Latin-1 / Latin Ext-A
/// decomposition table, and canonical combining class ordering).
pub fn to_nfd(s: &str) -> String {
    let mut runes: Vec<char> = Vec::with_capacity(s.len());
    for ch in s.chars() {
        let cp = ch as u32;
        if (0xAC00..=0xD7A3).contains(&cp) {
            let s_index = cp - 0xAC00;
            let l = 0x1100 + s_index / 588;
            let v = 0x1161 + (s_index % 588) / 28;
            let t = s_index % 28;
            runes.push(char::from_u32(l).unwrap());
            runes.push(char::from_u32(v).unwrap());
            if t > 0 {
                runes.push(char::from_u32(0x11A7 + t).unwrap());
            }
            continue;
        }
        if let Some(dec) = latin_decomp(ch) {
            runes.extend_from_slice(dec);
            continue;
        }
        runes.push(ch);
    }

    // Insertion sort consecutive combining marks by CCC (matches Go normalize.go).
    for i in 1..runes.len() {
        let cc = combining_class(runes[i]);
        if cc == 0 {
            continue;
        }
        let mut j = i;
        while j > 0 && combining_class(runes[j - 1]) > cc {
            runes.swap(j - 1, j);
            j -= 1;
        }
    }
    runes.into_iter().collect()
}

fn combining_class(ch: char) -> u16 {
    let cp = ch as u32;
    match cp {
        0x0327 | 0x0328 => 202,
        0x031B => 216,
        0x0323 | 0x0324 | 0x0325 | 0x0326 | 0x0331 | 0x0332 => 220,
        0x0300 | 0x0301 | 0x0302 | 0x0303 | 0x0304 | 0x0306 | 0x0307 | 0x0308 | 0x0309
        | 0x030A | 0x030B | 0x030C | 0x030F | 0x0311 | 0x0313 | 0x0314 | 0x0342 => 230,
        0x0300..=0x036F => 230,
        _ => 0,
    }
}

fn latin_decomp(ch: char) -> Option<&'static [char]> {
    match ch as u32 {
        0x00C0 => Some(&['A', '\u{0300}']),
        0x00C1 => Some(&['A', '\u{0301}']),
        0x00C2 => Some(&['A', '\u{0302}']),
        0x00C3 => Some(&['A', '\u{0303}']),
        0x00C4 => Some(&['A', '\u{0308}']),
        0x00C5 => Some(&['A', '\u{030A}']),
        0x00C7 => Some(&['C', '\u{0327}']),
        0x00C8 => Some(&['E', '\u{0300}']),
        0x00C9 => Some(&['E', '\u{0301}']),
        0x00CA => Some(&['E', '\u{0302}']),
        0x00CB => Some(&['E', '\u{0308}']),
        0x00CC => Some(&['I', '\u{0300}']),
        0x00CD => Some(&['I', '\u{0301}']),
        0x00CE => Some(&['I', '\u{0302}']),
        0x00CF => Some(&['I', '\u{0308}']),
        0x00D1 => Some(&['N', '\u{0303}']),
        0x00D2 => Some(&['O', '\u{0300}']),
        0x00D3 => Some(&['O', '\u{0301}']),
        0x00D4 => Some(&['O', '\u{0302}']),
        0x00D5 => Some(&['O', '\u{0303}']),
        0x00D6 => Some(&['O', '\u{0308}']),
        0x00D9 => Some(&['U', '\u{0300}']),
        0x00DA => Some(&['U', '\u{0301}']),
        0x00DB => Some(&['U', '\u{0302}']),
        0x00DC => Some(&['U', '\u{0308}']),
        0x00DD => Some(&['Y', '\u{0301}']),
        0x00E0 => Some(&['a', '\u{0300}']),
        0x00E1 => Some(&['a', '\u{0301}']),
        0x00E2 => Some(&['a', '\u{0302}']),
        0x00E3 => Some(&['a', '\u{0303}']),
        0x00E4 => Some(&['a', '\u{0308}']),
        0x00E5 => Some(&['a', '\u{030A}']),
        0x00E7 => Some(&['c', '\u{0327}']),
        0x00E8 => Some(&['e', '\u{0300}']),
        0x00E9 => Some(&['e', '\u{0301}']),
        0x00EA => Some(&['e', '\u{0302}']),
        0x00EB => Some(&['e', '\u{0308}']),
        0x00EC => Some(&['i', '\u{0300}']),
        0x00ED => Some(&['i', '\u{0301}']),
        0x00EE => Some(&['i', '\u{0302}']),
        0x00EF => Some(&['i', '\u{0308}']),
        0x00F1 => Some(&['n', '\u{0303}']),
        0x00F2 => Some(&['o', '\u{0300}']),
        0x00F3 => Some(&['o', '\u{0301}']),
        0x00F4 => Some(&['o', '\u{0302}']),
        0x00F5 => Some(&['o', '\u{0303}']),
        0x00F6 => Some(&['o', '\u{0308}']),
        0x00F9 => Some(&['u', '\u{0300}']),
        0x00FA => Some(&['u', '\u{0301}']),
        0x00FB => Some(&['u', '\u{0302}']),
        0x00FC => Some(&['u', '\u{0308}']),
        0x00FD => Some(&['y', '\u{0301}']),
        0x00FF => Some(&['y', '\u{0308}']),
        0x0100 => Some(&['A', '\u{0304}']),
        0x0101 => Some(&['a', '\u{0304}']),
        0x0102 => Some(&['A', '\u{0306}']),
        0x0103 => Some(&['a', '\u{0306}']),
        0x0104 => Some(&['A', '\u{0328}']),
        0x0105 => Some(&['a', '\u{0328}']),
        0x0106 => Some(&['C', '\u{0301}']),
        0x0107 => Some(&['c', '\u{0301}']),
        0x0108 => Some(&['C', '\u{0302}']),
        0x0109 => Some(&['c', '\u{0302}']),
        0x010A => Some(&['C', '\u{0307}']),
        0x010B => Some(&['c', '\u{0307}']),
        0x010C => Some(&['C', '\u{030C}']),
        0x010D => Some(&['c', '\u{030C}']),
        0x010E => Some(&['D', '\u{030C}']),
        0x010F => Some(&['d', '\u{030C}']),
        0x0112 => Some(&['E', '\u{0304}']),
        0x0113 => Some(&['e', '\u{0304}']),
        0x0114 => Some(&['E', '\u{0306}']),
        0x0115 => Some(&['e', '\u{0306}']),
        0x0116 => Some(&['E', '\u{0307}']),
        0x0117 => Some(&['e', '\u{0307}']),
        0x0118 => Some(&['E', '\u{0328}']),
        0x0119 => Some(&['e', '\u{0328}']),
        0x011A => Some(&['E', '\u{030C}']),
        0x011B => Some(&['e', '\u{030C}']),
        0x011C => Some(&['G', '\u{0302}']),
        0x011D => Some(&['g', '\u{0302}']),
        0x011E => Some(&['G', '\u{0306}']),
        0x011F => Some(&['g', '\u{0306}']),
        0x0120 => Some(&['G', '\u{0307}']),
        0x0121 => Some(&['g', '\u{0307}']),
        0x0122 => Some(&['G', '\u{0327}']),
        0x0123 => Some(&['g', '\u{0327}']),
        0x0124 => Some(&['H', '\u{0302}']),
        0x0125 => Some(&['h', '\u{0302}']),
        0x0128 => Some(&['I', '\u{0303}']),
        0x0129 => Some(&['i', '\u{0303}']),
        0x012A => Some(&['I', '\u{0304}']),
        0x012B => Some(&['i', '\u{0304}']),
        0x012C => Some(&['I', '\u{0306}']),
        0x012D => Some(&['i', '\u{0306}']),
        0x012E => Some(&['I', '\u{0328}']),
        0x012F => Some(&['i', '\u{0328}']),
        0x0130 => Some(&['I', '\u{0307}']),
        0x0134 => Some(&['J', '\u{0302}']),
        0x0135 => Some(&['j', '\u{0302}']),
        0x0136 => Some(&['K', '\u{0327}']),
        0x0137 => Some(&['k', '\u{0327}']),
        0x0139 => Some(&['L', '\u{0301}']),
        0x013A => Some(&['l', '\u{0301}']),
        0x013B => Some(&['L', '\u{0327}']),
        0x013C => Some(&['l', '\u{0327}']),
        0x013D => Some(&['L', '\u{030C}']),
        0x013E => Some(&['l', '\u{030C}']),
        0x0143 => Some(&['N', '\u{0301}']),
        0x0144 => Some(&['n', '\u{0301}']),
        0x0145 => Some(&['N', '\u{0327}']),
        0x0146 => Some(&['n', '\u{0327}']),
        0x0147 => Some(&['N', '\u{030C}']),
        0x0148 => Some(&['n', '\u{030C}']),
        0x014C => Some(&['O', '\u{0304}']),
        0x014D => Some(&['o', '\u{0304}']),
        0x014E => Some(&['O', '\u{0306}']),
        0x014F => Some(&['o', '\u{0306}']),
        0x0150 => Some(&['O', '\u{030B}']),
        0x0151 => Some(&['o', '\u{030B}']),
        0x0154 => Some(&['R', '\u{0301}']),
        0x0155 => Some(&['r', '\u{0301}']),
        0x0156 => Some(&['R', '\u{0327}']),
        0x0157 => Some(&['r', '\u{0327}']),
        0x0158 => Some(&['R', '\u{030C}']),
        0x0159 => Some(&['r', '\u{030C}']),
        0x015A => Some(&['S', '\u{0301}']),
        0x015B => Some(&['s', '\u{0301}']),
        0x015C => Some(&['S', '\u{0302}']),
        0x015D => Some(&['s', '\u{0302}']),
        0x015E => Some(&['S', '\u{0327}']),
        0x015F => Some(&['s', '\u{0327}']),
        0x0160 => Some(&['S', '\u{030C}']),
        0x0161 => Some(&['s', '\u{030C}']),
        0x0162 => Some(&['T', '\u{0327}']),
        0x0163 => Some(&['t', '\u{0327}']),
        0x0164 => Some(&['T', '\u{030C}']),
        0x0165 => Some(&['t', '\u{030C}']),
        0x0168 => Some(&['U', '\u{0303}']),
        0x0169 => Some(&['u', '\u{0303}']),
        0x016A => Some(&['U', '\u{0304}']),
        0x016B => Some(&['u', '\u{0304}']),
        0x016C => Some(&['U', '\u{0306}']),
        0x016D => Some(&['u', '\u{0306}']),
        0x016E => Some(&['U', '\u{030A}']),
        0x016F => Some(&['u', '\u{030A}']),
        0x0170 => Some(&['U', '\u{030B}']),
        0x0171 => Some(&['u', '\u{030B}']),
        0x0172 => Some(&['U', '\u{0328}']),
        0x0173 => Some(&['u', '\u{0328}']),
        0x0174 => Some(&['W', '\u{0302}']),
        0x0175 => Some(&['w', '\u{0302}']),
        0x0176 => Some(&['Y', '\u{0302}']),
        0x0177 => Some(&['y', '\u{0302}']),
        0x0178 => Some(&['Y', '\u{0308}']),
        0x0179 => Some(&['Z', '\u{0301}']),
        0x017A => Some(&['z', '\u{0301}']),
        0x017B => Some(&['Z', '\u{0307}']),
        0x017C => Some(&['z', '\u{0307}']),
        0x017D => Some(&['Z', '\u{030C}']),
        0x017E => Some(&['z', '\u{030C}']),
        0x1E0C => Some(&['D', '\u{0323}']),
        0x1E0D => Some(&['d', '\u{0323}']),
        0x1E24 => Some(&['H', '\u{0323}']),
        0x1E25 => Some(&['h', '\u{0323}']),
        0x1E62 => Some(&['S', '\u{0323}']),
        0x1E63 => Some(&['s', '\u{0323}']),
        0x1EB8 => Some(&['E', '\u{0323}']),
        0x1EB9 => Some(&['e', '\u{0323}']),
        0x1EBF => Some(&['e', '\u{0302}', '\u{0301}']),
        0x1EC7 => Some(&['e', '\u{0302}', '\u{0323}']),
        0x212B => Some(&['A', '\u{030A}']),
        _ => None,
    }
}
