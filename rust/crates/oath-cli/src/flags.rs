//! Go `flag`-style CLI argument parser supporting both `-flag` and `--flag`,
//! `-flag=val` and `--flag=val`, repeatable string flags, integer/bool flags,
//! and `--` end-of-flags terminator.

use std::collections::BTreeMap;

/// Specification of one flag accepted by a `FlagSet`.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub enum FlagKind {
    Bool,
    String,
    Int,
    U64,
    Usize,
    StringList,
}

/// Parsed values produced by `FlagSet::parse`.
#[derive(Debug, Default)]
pub struct ParsedFlags {
    bools: BTreeMap<String, bool>,
    strings: BTreeMap<String, String>,
    ints: BTreeMap<String, i64>,
    u64s: BTreeMap<String, u64>,
    usizes: BTreeMap<String, usize>,
    lists: BTreeMap<String, Vec<String>>,
    /// Flags that were explicitly provided on the command line.
    explicit: BTreeMap<String, bool>,
    pub positional: Vec<String>,
}

impl ParsedFlags {
    pub fn get_bool(&self, name: &str) -> bool {
        self.bools.get(name).copied().unwrap_or(false)
    }

    pub fn get_string(&self, name: &str) -> &str {
        self.strings.get(name).map(String::as_str).unwrap_or("")
    }

    pub fn get_int(&self, name: &str) -> i64 {
        self.ints.get(name).copied().unwrap_or(0)
    }

    pub fn get_u64(&self, name: &str) -> u64 {
        self.u64s.get(name).copied().unwrap_or(0)
    }

    #[allow(dead_code)]
    pub fn get_usize(&self, name: &str) -> usize {
        self.usizes.get(name).copied().unwrap_or(0)
    }

    pub fn get_list(&self, name: &str) -> &[String] {
        self.lists.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn is_set(&self, name: &str) -> bool {
        self.explicit.get(name).copied().unwrap_or(false)
    }
}

/// Go `flag.FlagSet` equivalent with `ContinueOnError` semantics.
pub struct FlagSet {
    name: String,
    defs: BTreeMap<String, FlagKind>,
    defaults: ParsedFlags,
}

impl FlagSet {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            defs: BTreeMap::new(),
            defaults: ParsedFlags::default(),
        }
    }

    pub fn bool_flag(mut self, name: &str, default: bool) -> Self {
        self.defs.insert(name.to_string(), FlagKind::Bool);
        self.defaults.bools.insert(name.to_string(), default);
        self
    }

    pub fn string_flag(mut self, name: &str, default: &str) -> Self {
        self.defs.insert(name.to_string(), FlagKind::String);
        self.defaults
            .strings
            .insert(name.to_string(), default.to_string());
        self
    }

    pub fn int_flag(mut self, name: &str, default: i64) -> Self {
        self.defs.insert(name.to_string(), FlagKind::Int);
        self.defaults.ints.insert(name.to_string(), default);
        self
    }

    pub fn u64_flag(mut self, name: &str, default: u64) -> Self {
        self.defs.insert(name.to_string(), FlagKind::U64);
        self.defaults.u64s.insert(name.to_string(), default);
        self
    }

    #[allow(dead_code)]
    pub fn usize_flag(mut self, name: &str, default: usize) -> Self {
        self.defs.insert(name.to_string(), FlagKind::Usize);
        self.defaults.usizes.insert(name.to_string(), default);
        self
    }

    pub fn string_list_flag(mut self, name: &str) -> Self {
        self.defs.insert(name.to_string(), FlagKind::StringList);
        self.defaults.lists.insert(name.to_string(), Vec::new());
        self
    }

    /// Parses `args` using Go `flag.FlagSet` rules:
    /// - stops at first non-flag argument (or `-`) and places remaining args in `positional`
    /// - `--` stops flag parsing and places subsequent args in `positional`
    /// - accepts `-name`, `--name`, `-name=value`, `--name=value`
    /// - `-h`, `--h`, `-help`, `--help` return `Err("help")` unless defined
    pub fn parse(self, args: &[String]) -> Result<ParsedFlags, String> {
        let mut out = self.defaults;
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                out.positional.extend(args[i + 1..].iter().cloned());
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                out.positional.extend(args[i..].iter().cloned());
                break;
            }
            let num_minuses = if arg.starts_with("--") { 2 } else { 1 };
            let stripped = &arg[num_minuses..];
            if stripped.is_empty() || stripped.starts_with('-') || stripped.starts_with('=') {
                return Err(format!("bad flag syntax: {arg}"));
            }
            let (name, inline_val) = match stripped.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (stripped, None),
            };
            let Some(kind) = self.defs.get(name) else {
                if name == "h" || name == "help" {
                    return Err("help".to_string());
                }
                return Err(format!("flag provided but not defined: -{name}"));
            };
            out.explicit.insert(name.to_string(), true);
            match kind {
                FlagKind::Bool => {
                    let v = parse_go_bool(inline_val, name)?;
                    out.bools.insert(name.to_string(), v);
                }
                FlagKind::String => {
                    let v = take_flag_value(args, &mut i, inline_val, name)?;
                    out.strings.insert(name.to_string(), v);
                }
                FlagKind::Int => {
                    let raw = take_flag_value(args, &mut i, inline_val, name)?;
                    let v = parse_go_i64(&raw).map_err(|_| {
                        format!(
                            "invalid value {raw:?} for flag -{name}: parse error ({})",
                            self.name
                        )
                    })?;
                    out.ints.insert(name.to_string(), v);
                }
                FlagKind::U64 => {
                    let raw = take_flag_value(args, &mut i, inline_val, name)?;
                    let v = raw.parse::<u64>().map_err(|_| {
                        format!(
                            "invalid value {raw:?} for flag -{name}: parse error ({})",
                            self.name
                        )
                    })?;
                    out.u64s.insert(name.to_string(), v);
                }
                FlagKind::Usize => {
                    let raw = take_flag_value(args, &mut i, inline_val, name)?;
                    let v = raw.parse::<usize>().map_err(|_| {
                        format!(
                            "invalid value {raw:?} for flag -{name}: parse error ({})",
                            self.name
                        )
                    })?;
                    out.usizes.insert(name.to_string(), v);
                }
                FlagKind::StringList => {
                    let v = take_flag_value(args, &mut i, inline_val, name)?;
                    out.lists.entry(name.to_string()).or_default().push(v);
                }
            }
            i += 1;
        }
        Ok(out)
    }
}

fn take_flag_value(
    args: &[String],
    i: &mut usize,
    inline: Option<&str>,
    name: &str,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v.to_string());
    }
    if *i + 1 >= args.len() {
        return Err(format!("flag needs an argument: -{name}"));
    }
    *i += 1;
    Ok(args[*i].clone())
}

fn parse_go_bool(inline: Option<&str>, name: &str) -> Result<bool, String> {
    match inline {
        None => Ok(true),
        Some("1") | Some("t") | Some("T") | Some("true") | Some("TRUE") | Some("True") => Ok(true),
        Some("0") | Some("f") | Some("F") | Some("false") | Some("FALSE") | Some("False") => {
            Ok(false)
        }
        Some(other) => Err(format!(
            "invalid boolean value {other:?} for -{name}: parse error"
        )),
    }
}

fn parse_go_i64(s: &str) -> Result<i64, std::num::ParseIntError> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16)
    } else if let Some(neg_hex) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        i64::from_str_radix(neg_hex, 16).map(|v| -v)
    } else {
        s.parse::<i64>()
    }
}

/// Parses a Go-style `time.Duration` string (e.g., `"30s"`, `"5m"`, `"1h30m"`, `"500ms"`, `"1.5s"`, `"0"`).
pub fn parse_go_duration_ms(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("time: invalid duration \"\"".to_string());
    }
    if s == "0" {
        return Ok(0);
    }
    if s.starts_with('-') {
        return Err(format!("duration must not be negative: {raw:?}"));
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut total_ns: u128 = 0;

    while idx < bytes.len() {
        let num_start = idx;
        let mut saw_digit = false;
        let mut saw_dot = false;
        while idx < bytes.len() {
            let b = bytes[idx];
            if b.is_ascii_digit() {
                saw_digit = true;
                idx += 1;
            } else if b == b'.' && !saw_dot {
                saw_dot = true;
                idx += 1;
            } else {
                break;
            }
        }
        if !saw_digit {
            return Err(format!("time: invalid duration {raw:?}"));
        }
        let num_str = &s[num_start..idx];
        let unit_start = idx;
        while idx < bytes.len() && !bytes[idx].is_ascii_digit() && bytes[idx] != b'.' {
            idx += 1;
        }
        let unit = &s[unit_start..idx];
        let scale_ns: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3600 * 1_000_000_000,
            _ => return Err(format!("time: unknown unit {unit:?} in duration {raw:?}")),
        };
        let val: f64 = num_str
            .parse()
            .map_err(|_| format!("time: invalid duration {raw:?}"))?;
        let ns = (val * scale_ns as f64).round();
        if !ns.is_finite() || ns < 0.0 {
            return Err(format!("time: invalid duration {raw:?}"));
        }
        total_ns = total_ns.saturating_add(ns as u128);
    }

    let ms = total_ns / 1_000_000;
    if ms == 0 && total_ns > 0 {
        return Ok(1);
    }
    u64::try_from(ms).map_err(|_| format!("time: duration overflow {raw:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_go_style_flags_and_durations() {
        let fs = FlagSet::new("test")
            .bool_flag("json", false)
            .bool_flag("flag", true)
            .string_flag("repo", ".")
            .int_flag("limit", 50)
            .string_list_flag("pkg");
        let args: Vec<String> = [
            "-json",
            "--flag=false",
            "-repo",
            "/tmp/r",
            "--limit=10",
            "-pkg",
            "a",
            "--pkg=b",
            "--",
            "-count=0",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let parsed = fs.parse(&args).unwrap();
        assert!(parsed.get_bool("json"));
        assert!(!parsed.get_bool("flag"));
        assert_eq!(parsed.get_string("repo"), "/tmp/r");
        assert_eq!(parsed.get_int("limit"), 10);
        assert_eq!(parsed.get_list("pkg"), &["a", "b"]);
        assert_eq!(parsed.positional, vec!["-count=0"]);

        assert_eq!(parse_go_duration_ms("0").unwrap(), 0);
        assert_eq!(parse_go_duration_ms("500ms").unwrap(), 500);
        assert_eq!(parse_go_duration_ms("2m30s").unwrap(), 150_000);
        assert_eq!(parse_go_duration_ms("1.5s").unwrap(), 1_500);
        assert!(parse_go_duration_ms("-1s").is_err());
        assert!(parse_go_duration_ms("10x").is_err());
    }
}
