//! Strict RFC 8259 parser and RFC 8785 JSON Canonicalization Scheme (JCS) encoder
//! matching `internal/receipt/jcs.go` byte for byte.

use crate::types::{
    GateStatus, OathError, REASON_DUPLICATE_JSON_KEY, REASON_INVALID_SIGNATURE_OR_SCHEMA,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

const MAX_JSON_NESTING_DEPTH: usize = 512;

#[derive(Debug, Clone)]
enum JsonNode {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonNode>),
    Object(Vec<(String, JsonNode)>),
}

struct StrictParser<'a> {
    data: &'a [u8],
    pos: usize,
}

/// Validates strict RFC 8259 JSON (rejecting invalid UTF-8, duplicate keys at any depth,
/// unpaired UTF-16 surrogates, non-finite numbers, and trailing tokens) and emits strict
/// RFC 8785 JCS canonical bytes.
pub fn canonicalize_json(raw: &[u8]) -> Result<Vec<u8>, OathError> {
    if std::str::from_utf8(raw).is_err() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid UTF-8 in JSON input",
            false,
        ));
    }
    let mut parser = StrictParser { data: raw, pos: 0 };
    let node = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.data.len() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("trailing data after JSON value at byte offset {}", parser.pos),
            false,
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    write_canonical_node(&mut out, &node)?;
    Ok(out)
}

/// Rejects exact duplicate keys and case-colliding keys (e.g. `"mode"` + `"MODE"`)
/// across every object in `raw`, plus all strict RFC 8259 violations.
pub fn validate_strict_json_no_case_collisions(raw: &[u8]) -> Result<(), OathError> {
    if std::str::from_utf8(raw).is_err() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid UTF-8 in JSON input",
            false,
        ));
    }
    let mut parser = StrictParser { data: raw, pos: 0 };
    let node = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.data.len() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("trailing data after JSON value at byte offset {}", parser.pos),
            false,
        ));
    }
    check_case_collisions(&node)
}

fn check_case_collisions(node: &JsonNode) -> Result<(), OathError> {
    match node {
        JsonNode::Array(arr) => {
            for elem in arr {
                check_case_collisions(elem)?;
            }
        }
        JsonNode::Object(members) => {
            let mut seen_fold: HashMap<String, &str> = HashMap::with_capacity(members.len());
            for (k, v) in members {
                let lower = k.to_lowercase();
                if let Some(prev) = seen_fold.insert(lower, k.as_str()) {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_DUPLICATE_JSON_KEY,
                        format!("case-colliding duplicate JSON keys {prev:?} and {k:?}"),
                        false,
                    ));
                }
                check_case_collisions(v)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Serializes `value` as JSON, canonicalizes it per RFC 8785, and returns `(canonical_bytes, sha256_hex)`.
pub fn canonical_json_and_sha256<T: Serialize>(value: &T) -> Result<(Vec<u8>, String), OathError> {
    let raw = serde_json::to_vec(value).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("marshal for canonical hash failed: {e}"),
            false,
        )
    })?;
    let canon = canonicalize_json(&raw)?;
    let digest = sha256_hex(&canon);
    Ok((canon, digest))
}

/// Computes lowercase hex SHA-256 of raw bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    let sum = Sha256::digest(data);
    hex::encode(sum)
}

impl<'a> StrictParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.data.len() {
            match self.data[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonNode, OathError> {
        if depth > MAX_JSON_NESTING_DEPTH {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "JSON nesting depth limit exceeded",
                false,
            ));
        }
        self.skip_ws();
        if self.pos >= self.data.len() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "unexpected end of JSON input",
                false,
            ));
        }
        match self.data[self.pos] {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => Ok(JsonNode::String(self.parse_string()?)),
            b't' if self.data[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(JsonNode::Bool(true))
            }
            b'f' if self.data[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(JsonNode::Bool(false))
            }
            b'n' if self.data[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(JsonNode::Null)
            }
            b'-' | b'0'..=b'9' => Ok(JsonNode::Number(self.parse_number()?)),
            _ => Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("invalid JSON token at byte offset {}", self.pos),
                false,
            )),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonNode, OathError> {
        self.pos += 1; // '{'
        self.skip_ws();
        if self.pos >= self.data.len() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "unterminated JSON object",
                false,
            ));
        }
        if self.data[self.pos] == b'}' {
            self.pos += 1;
            return Ok(JsonNode::Object(Vec::new()));
        }
        let mut members = Vec::new();
        let mut seen = HashSet::new();
        loop {
            self.skip_ws();
            if self.pos >= self.data.len() || self.data[self.pos] != b'"' {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("expected JSON object key string at byte offset {}", self.pos),
                    false,
                ));
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_DUPLICATE_JSON_KEY,
                    format!("duplicate JSON object key {key:?}"),
                    false,
                ));
            }
            self.skip_ws();
            if self.pos >= self.data.len() || self.data[self.pos] != b':' {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("expected ':' after object key at byte offset {}", self.pos),
                    false,
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            members.push((key, val));
            self.skip_ws();
            if self.pos >= self.data.len() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "unterminated JSON object",
                    false,
                ));
            }
            match self.data[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Ok(JsonNode::Object(members));
                }
                _ => {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!("expected ',' or '}}' in object at byte offset {}", self.pos),
                        false,
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonNode, OathError> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.pos >= self.data.len() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "unterminated JSON array",
                false,
            ));
        }
        if self.data[self.pos] == b']' {
            self.pos += 1;
            return Ok(JsonNode::Array(Vec::new()));
        }
        let mut arr = Vec::new();
        loop {
            let val = self.parse_value(depth)?;
            arr.push(val);
            self.skip_ws();
            if self.pos >= self.data.len() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "unterminated JSON array",
                    false,
                ));
            }
            match self.data[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Ok(JsonNode::Array(arr));
                }
                _ => {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!("expected ',' or ']' in array at byte offset {}", self.pos),
                        false,
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, OathError> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("unescaped control character 0x{b:02x} in JSON string"),
                    false,
                ));
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.data.len() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        "unterminated escape in JSON string",
                        false,
                    ));
                }
                let esc = self.data[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let ch = self.parse_unicode_escape()?;
                        out.push(ch);
                    }
                    _ => {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            format!("invalid escape sequence \\{} in JSON string", esc as char),
                            false,
                        ));
                    }
                }
                continue;
            }
            if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let rest = std::str::from_utf8(&self.data[self.pos..]).map_err(|_| {
                    OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        "invalid UTF-8 sequence in JSON string",
                        false,
                    )
                })?;
                let ch = rest.chars().next().unwrap();
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "unterminated JSON string",
            false,
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, OathError> {
        if self.pos + 4 > self.data.len() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "truncated \\u escape in JSON string",
                false,
            ));
        }
        let mut v: u16 = 0;
        for i in 0..4 {
            let c = self.data[self.pos + i];
            v <<= 4;
            match c {
                b'0'..=b'9' => v |= (c - b'0') as u16,
                b'a'..=b'f' => v |= (c - b'a' + 10) as u16,
                b'A'..=b'F' => v |= (c - b'A' + 10) as u16,
                _ => {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        "invalid hex digit in \\u escape",
                        false,
                    ));
                }
            }
        }
        self.pos += 4;
        Ok(v)
    }

    fn parse_unicode_escape(&mut self) -> Result<char, OathError> {
        let r1 = self.parse_hex4()?;
        if (0xD800..=0xDFFF).contains(&r1) {
            if r1 >= 0xDC00 {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "unpaired low UTF-16 surrogate in JSON string",
                    false,
                ));
            }
            if self.pos + 2 > self.data.len()
                || self.data[self.pos] != b'\\'
                || self.data[self.pos + 1] != b'u'
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "unpaired high UTF-16 surrogate in JSON string",
                    false,
                ));
            }
            self.pos += 2;
            let r2 = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&r2) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "invalid low UTF-16 surrogate pair in JSON string",
                    false,
                ));
            }
            let cp = 0x10000 + (((r1 as u32 - 0xD800) << 10) | (r2 as u32 - 0xDC00));
            return char::from_u32(cp).ok_or_else(|| {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "invalid UTF-16 surrogate pair",
                    false,
                )
            });
        }
        char::from_u32(r1 as u32).ok_or_else(|| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "invalid unicode scalar",
                false,
            )
        })
    }

    fn parse_number(&mut self) -> Result<String, OathError> {
        let start = self.pos;
        if self.data[self.pos] == b'-' {
            self.pos += 1;
            if self.pos >= self.data.len() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "invalid JSON number",
                    false,
                ));
            }
        }
        if self.data[self.pos] == b'0' {
            self.pos += 1;
        } else if (b'1'..=b'9').contains(&self.data[self.pos]) {
            self.pos += 1;
            while self.pos < self.data.len() && self.data[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        } else {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "invalid JSON number",
                false,
            ));
        }
        if self.pos < self.data.len() && self.data[self.pos] == b'.' {
            self.pos += 1;
            if self.pos >= self.data.len() || !self.data[self.pos].is_ascii_digit() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "invalid fraction in JSON number",
                    false,
                ));
            }
            while self.pos < self.data.len() && self.data[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.data.len() && (self.data[self.pos] == b'e' || self.data[self.pos] == b'E') {
            self.pos += 1;
            if self.pos < self.data.len() && (self.data[self.pos] == b'+' || self.data[self.pos] == b'-') {
                self.pos += 1;
            }
            if self.pos >= self.data.len() || !self.data[self.pos].is_ascii_digit() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "invalid exponent in JSON number",
                    false,
                ));
            }
            while self.pos < self.data.len() && self.data[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.data[start..self.pos])
            .expect("ascii number")
            .to_string();
        let _ = format_jcs_number(&raw)?;
        Ok(raw)
    }
}

fn write_canonical_node(out: &mut Vec<u8>, node: &JsonNode) -> Result<(), OathError> {
    match node {
        JsonNode::Null => out.extend_from_slice(b"null"),
        JsonNode::Bool(true) => out.extend_from_slice(b"true"),
        JsonNode::Bool(false) => out.extend_from_slice(b"false"),
        JsonNode::Number(raw) => {
            let s = format_jcs_number(raw)?;
            out.extend_from_slice(s.as_bytes());
        }
        JsonNode::String(s) => write_jcs_string(out, s),
        JsonNode::Array(arr) => {
            out.push(b'[');
            for (i, elem) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical_node(out, elem)?;
            }
            out.push(b']');
        }
        JsonNode::Object(members) => {
            let mut keyed: Vec<(Vec<u16>, &str, &JsonNode)> = members
                .iter()
                .map(|(k, v)| (k.encode_utf16().collect::<Vec<u16>>(), k.as_str(), v))
                .collect();
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            out.push(b'{');
            for (i, (_, k, v)) in keyed.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_jcs_string(out, k);
                out.push(b':');
                write_canonical_node(out, v)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Serializes `s` per RFC 8785 §3.2.2.2 (minimal escaping, lowercase hex).
fn write_jcs_string(out: &mut Vec<u8>, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(br#"\""#),
            '\\' => out.extend_from_slice(br#"\\"#),
            '\u{0008}' => out.extend_from_slice(br#"\b"#),
            '\u{000C}' => out.extend_from_slice(br#"\f"#),
            '\n' => out.extend_from_slice(br#"\n"#),
            '\r' => out.extend_from_slice(br#"\r"#),
            '\t' => out.extend_from_slice(br#"\t"#),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.extend_from_slice(br#"\u00"#);
                out.push(HEX[(b >> 4) as usize]);
                out.push(HEX[(b & 0x0f) as usize]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// Formats a JSON number lexeme per RFC 8785 §3.2.2.3 (ES2019 Number::toString),
/// matching Go's `formatJCSNumber` in `internal/receipt/jcs.go`.
pub fn format_jcs_number(raw: &str) -> Result<String, OathError> {
    let f: f64 = raw.parse().map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid JSON number {raw:?}: {e}"),
            false,
        )
    })?;
    if !f.is_finite() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("non-finite JSON number {raw:?}"),
            false,
        ));
    }
    if f == 0.0 {
        return Ok("0".to_string());
    }

    let neg = f.is_sign_negative();
    let abs_f = f.abs();
    // Use ryu for exact shortest round-trip IEEE 754 digits, then normalize per ES2019.
    let mut rbuf = ryu::Buffer::new();
    let rstr = rbuf.format_finite(abs_f);
    let (digits, n) = extract_shortest_digits_and_n(rstr);
    let k = digits.len() as isize;

    let mut out = String::new();
    if neg {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else if k == 1 {
        out.push_str(&digits);
        out.push('e');
        if n - 1 >= 0 {
            out.push('+');
        }
        out.push_str(&(n - 1).to_string());
    } else {
        out.push_str(&digits[..1]);
        out.push('.');
        out.push_str(&digits[1..]);
        out.push('e');
        if n - 1 >= 0 {
            out.push('+');
        }
        out.push_str(&(n - 1).to_string());
    }
    Ok(out)
}

/// Converts ryu's shortest finite representation into `(significant_digits, n)`
/// such that `value == 0.<digits> * 10^n` with no leading or trailing zeros.
fn extract_shortest_digits_and_n(s: &str) -> (String, isize) {
    let (mant, exp) = match s.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<isize>().expect("ryu exponent")),
        None => (s, 0),
    };
    let (int_part, frac_part) = match mant.split_once('.') {
        Some((i, f)) => (i, f),
        None => (mant, ""),
    };

    let mut all = String::with_capacity(int_part.len() + frac_part.len());
    all.push_str(int_part);
    all.push_str(frac_part);

    let first_nonzero = all.bytes().position(|b| b != b'0').expect("nonzero finite");
    let last_nonzero = all.bytes().rposition(|b| b != b'0').expect("nonzero finite");
    let digits = all[first_nonzero..=last_nonzero].to_string();
    let n = (int_part.len() as isize) - (first_nonzero as isize) + exp;
    (digits, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jcs_number_and_key_ordering_match_rfc8785() {
        assert_eq!(format_jcs_number("-0.0").unwrap(), "0");
        assert_eq!(format_jcs_number("1e20").unwrap(), "100000000000000000000");
        assert_eq!(format_jcs_number("1e21").unwrap(), "1e+21");
        assert_eq!(format_jcs_number("0.000001").unwrap(), "0.000001");
        assert_eq!(format_jcs_number("0.0000001").unwrap(), "1e-7");
        assert_eq!(format_jcs_number("100.00").unwrap(), "100");
        assert_eq!(format_jcs_number("1e-400").unwrap(), "0");
        assert!(format_jcs_number("1e400").is_err());

        // RFC 8785 UTF-16 key ordering: U+E000 (0xE000) > U+1F600 (0xD83D 0xDE00)
        let input = "{\"\\uE000\":1,\"\\uD83D\\uDE00\":2,\"b\":3,\"a\":4}";
        let canon = String::from_utf8(canonicalize_json(input.as_bytes()).unwrap()).unwrap();
        assert_eq!(canon, "{\"a\":4,\"b\":3,\"\u{1F600}\":2,\"\u{E000}\":1}");
    }

    #[test]
    fn rejects_duplicates_surrogates_and_trailing_garbage() {
        assert!(canonicalize_json(br#"{"a":1,"a":2}"#).is_err());
        assert!(validate_strict_json_no_case_collisions(br#"{"a":1,"A":2}"#).is_err());
        assert!(canonicalize_json(br#""\uD800""#).is_err());
        assert!(canonicalize_json(br#""\uDC00""#).is_err());
        assert!(canonicalize_json(br#"{"a":1} trailing"#).is_err());
    }
}
