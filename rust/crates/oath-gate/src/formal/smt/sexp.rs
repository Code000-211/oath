//! Pure-Rust SMT-LIB 2.7 S-expression parser and concrete-model evaluator (R29).
//!
//! Uses `num_bigint::BigInt` for arbitrary-precision integer arithmetic and exact
//! SMT-LIB 2.7 Euclidean `div`/`mod` semantics (`a = b * q + r`, `0 <= r < |b|`).

use num_bigint::BigInt;
use num_traits::{Signed, Zero};
use std::collections::{BTreeMap, BTreeSet};

const MAX_SEXP_DEPTH: usize = 512;
const MAX_SEXP_TOKENS: usize = 100_000;

/// Distinguishes `Bool` and `Int` values in concrete SMT-LIB 2.7 model evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    Bool,
    Int,
}

/// Typed concrete value in an SMT-LIB 2.7 model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Bool(bool),
    Int(BigInt),
}

impl Value {
    /// Returns the value kind tag.
    pub fn kind(&self) -> ValueKind {
        match self {
            Value::Bool(_) => ValueKind::Bool,
            Value::Int(_) => ValueKind::Int,
        }
    }

    /// Constructs a Boolean model value.
    pub fn bool_val(b: bool) -> Self {
        Value::Bool(b)
    }

    /// Constructs an arbitrary-precision integer model value from `i64`.
    pub fn int_val(n: i64) -> Self {
        Value::Int(BigInt::from(n))
    }

    /// Constructs an integer model value from a `BigInt`.
    pub fn big_int_val(n: BigInt) -> Self {
        Value::Int(n)
    }

    fn equal(&self, other: &Value) -> Result<bool, EvalError> {
        match (self, other) {
            (Value::Bool(a), Value::Bool(b)) => Ok(a == b),
            (Value::Int(a), Value::Int(b)) => Ok(a == b),
            _ => Err(EvalError::Other(
                "type mismatch in equality comparison".to_string(),
            )),
        }
    }
}

/// Constructs a Boolean model value.
pub fn bool_val(b: bool) -> Value {
    Value::Bool(b)
}

/// Constructs an arbitrary-precision integer model value from `i64`.
pub fn int_val(n: i64) -> Value {
    Value::Int(BigInt::from(n))
}

/// Constructs an integer model value from a `BigInt`.
pub fn big_int_val(n: BigInt) -> Value {
    Value::Int(n)
}

#[derive(Debug, Clone)]
pub(crate) enum EvalError {
    DivByZero,
    Other(String),
}

impl std::fmt::Display for EvalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EvalError::DivByZero => f.write_str("division by zero"),
            EvalError::Other(msg) => f.write_str(msg),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum Sexp {
    Atom(String),
    List(Vec<Sexp>),
}

pub(crate) fn parse_smt_lib_expr(src: &str) -> Result<Sexp, String> {
    let tokens = tokenize_smt_lib(src)?;
    if tokens.is_empty() {
        return Err("empty SMT-LIB expression".to_string());
    }
    let mut pos = 0usize;
    let expr = parse_sexp_node(&tokens, &mut pos, 0)?;
    if pos != tokens.len() {
        return Err(format!(
            "unexpected trailing token {:?} in SMT-LIB expression",
            tokens[pos]
        ));
    }
    Ok(expr)
}

pub(crate) fn tokenize_smt_lib(src: &str) -> Result<Vec<String>, String> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < n {
        let c = bytes[i];
        // Skip whitespace.
        if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
            continue;
        }
        // Skip SMT-LIB line comments.
        if c == b';' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if tokens.len() >= MAX_SEXP_TOKENS {
            return Err(format!("SMT-LIB token limit ({MAX_SEXP_TOKENS}) exceeded"));
        }
        if c == b'(' || c == b')' {
            tokens.push((c as char).to_string());
            i += 1;
            continue;
        }
        // Quoted symbol |...|.
        if c == b'|' {
            let start = i + 1;
            i += 1;
            while i < n && bytes[i] != b'|' {
                if bytes[i] == b'\\' {
                    return Err("invalid backslash inside quoted SMT-LIB symbol".to_string());
                }
                i += 1;
            }
            if i >= n {
                return Err("unterminated quoted SMT-LIB symbol".to_string());
            }
            if i == start {
                return Err("empty quoted SMT-LIB symbol".to_string());
            }
            tokens.push(format!("|{}|", &src[start..i]));
            i += 1;
            continue;
        }
        // String literal "..." (SMT-LIB 2.7 escapes quotes as "").
        if c == b'"' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < n {
                if bytes[i] == b'"' {
                    if i + 1 < n && bytes[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated SMT-LIB string literal".to_string());
            }
            tokens.push(src[start..i].to_string());
            continue;
        }
        // Regular atom / numeral / operator.
        let start = i;
        while i < n {
            if matches!(
                bytes[i],
                b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b';' | b'|' | b'"'
            ) {
                break;
            }
            i += 1;
        }
        tokens.push(src[start..i].to_string());
    }
    Ok(tokens)
}

fn parse_sexp_node(tokens: &[String], pos: &mut usize, depth: usize) -> Result<Sexp, String> {
    if depth > MAX_SEXP_DEPTH {
        return Err(format!(
            "SMT-LIB nesting depth limit ({MAX_SEXP_DEPTH}) exceeded"
        ));
    }
    let Some(tok) = tokens.get(*pos) else {
        return Err("unexpected end of SMT-LIB expression".to_string());
    };
    *pos += 1;
    if tok == ")" {
        return Err("unexpected ')' in SMT-LIB expression".to_string());
    }
    if tok != "(" {
        return Ok(Sexp::Atom(tok.clone()));
    }
    let mut list = Vec::new();
    loop {
        let Some(next) = tokens.get(*pos) else {
            return Err("unterminated '(' in SMT-LIB expression".to_string());
        };
        if next == ")" {
            *pos += 1;
            if list.is_empty() {
                return Err("empty S-expression '()' is invalid".to_string());
            }
            return Ok(Sexp::List(list));
        }
        let child = parse_sexp_node(tokens, pos, depth + 1)?;
        list.push(child);
    }
}

pub(crate) fn canonicalize_smt_symbol(sym: &str) -> &str {
    if sym.len() >= 2 && sym.starts_with('|') && sym.ends_with('|') {
        &sym[1..sym.len() - 1]
    } else {
        sym
    }
}

pub(crate) fn canonicalize_model(
    model: &BTreeMap<String, Value>,
) -> Result<BTreeMap<String, Value>, String> {
    let mut canon = BTreeMap::new();
    let mut orig_keys: BTreeMap<String, &str> = BTreeMap::new();
    for (k, v) in model {
        let ck = canonicalize_smt_symbol(k);
        if ck.is_empty() {
            return Err(format!("empty symbol {k:?} in model"));
        }
        if let Some(prev) = orig_keys.insert(ck.to_string(), k.as_str()) {
            return Err(format!(
                "conflicting model entries for symbol {ck:?} ({prev:?} and {k:?})"
            ));
        }
        canon.insert(ck.to_string(), v.clone());
    }
    Ok(canon)
}

fn is_reserved_smt_symbol(name: &str) -> bool {
    if matches!(
        name,
        "true"
            | "false"
            | "let"
            | "forall"
            | "exists"
            | "match"
            | "par"
            | "_"
            | "!"
            | "as"
            | "and"
            | "or"
            | "not"
            | "xor"
            | "=>"
            | "="
            | "distinct"
            | "ite"
            | "+"
            | "-"
            | "*"
            | "div"
            | "mod"
            | "abs"
            | "<"
            | "<="
            | ">"
            | ">="
            | "assert"
            | "check-sat"
            | "declare-fun"
            | "declare-const"
            | "define-fun"
            | "exit"
            | "get-model"
            | "set-logic"
            | "set-option"
            | "push"
            | "pop"
            | "reset"
            | "echo"
    ) {
        return true;
    }
    if is_int_literal(name) {
        return true;
    }
    // Also reject leading-zero unsigned numerals (e.g. "01").
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) struct EvalContext {
    model: BTreeMap<String, Value>,
    unbound: BTreeSet<String>,
}

impl EvalContext {
    pub(crate) fn new(model: BTreeMap<String, Value>) -> Self {
        Self {
            model,
            unbound: BTreeSet::new(),
        }
    }

    pub(crate) fn unbound_list(&self) -> Vec<String> {
        self.unbound.iter().cloned().collect()
    }

    fn lookup(&mut self, sym: &str) -> Result<Value, EvalError> {
        let canon = canonicalize_smt_symbol(sym);
        match self.model.get(canon) {
            Some(v) => Ok(v.clone()),
            None => {
                self.unbound.insert(canon.to_string());
                Err(EvalError::Other(format!("unbound variable {canon:?}")))
            }
        }
    }

    pub(crate) fn eval_bool(&mut self, expr: &Sexp) -> Result<bool, EvalError> {
        match self.eval(expr)? {
            Value::Bool(b) => Ok(b),
            Value::Int(_) => Err(EvalError::Other("expected Bool value, got Int".to_string())),
        }
    }

    fn eval_int(&mut self, expr: &Sexp) -> Result<BigInt, EvalError> {
        match self.eval(expr)? {
            Value::Int(n) => Ok(n),
            Value::Bool(_) => Err(EvalError::Other("expected Int value, got Bool".to_string())),
        }
    }

    fn eval_two_ints(&mut self, args: &[Sexp]) -> Result<(BigInt, BigInt), EvalError> {
        let mut vals = self.eval_all_ints(args)?;
        let b = vals.pop().expect("two args");
        let a = vals.pop().expect("two args");
        Ok((a, b))
    }

    fn eval_all_values(&mut self, args: &[Sexp]) -> Result<Vec<Value>, EvalError> {
        let mut vals = Vec::with_capacity(args.len());
        let mut first_err = None;
        for a in args {
            match self.eval(a) {
                Ok(v) => vals.push(v),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(vals)
    }

    fn eval_all_bools(&mut self, args: &[Sexp]) -> Result<Vec<bool>, EvalError> {
        let mut vals = Vec::with_capacity(args.len());
        let mut first_err = None;
        for a in args {
            match self.eval_bool(a) {
                Ok(v) => vals.push(v),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(vals)
    }

    fn eval_all_ints(&mut self, args: &[Sexp]) -> Result<Vec<BigInt>, EvalError> {
        let mut vals = Vec::with_capacity(args.len());
        let mut first_err = None;
        for a in args {
            match self.eval_int(a) {
                Ok(v) => vals.push(v),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(vals)
    }

    fn eval_atom(&mut self, atom: &str) -> Result<Value, EvalError> {
        match atom {
            "true" => return Ok(Value::Bool(true)),
            "false" => return Ok(Value::Bool(false)),
            _ => {}
        }
        if atom.len() >= 2 && atom.starts_with('"') && atom.ends_with('"') {
            return Err(EvalError::Other(format!(
                "unexpected string literal {atom:?} in Bool/Int expression"
            )));
        }
        if atom.len() >= 2 && atom.starts_with('|') && atom.ends_with('|') {
            return self.lookup(atom);
        }
        if is_int_literal(atom) {
            let n = atom
                .parse::<BigInt>()
                .map_err(|_| EvalError::Other(format!("invalid integer literal {atom:?}")))?;
            return Ok(Value::Int(n));
        }
        self.lookup(atom)
    }

    fn eval_let(&mut self, args: &[Sexp]) -> Result<Value, EvalError> {
        if args.len() != 2 {
            return Err(EvalError::Other(format!(
                "let expects 2 arguments (bindings body), got {}",
                args.len()
            )));
        }
        let Sexp::List(bindings) = &args[0] else {
            return Err(EvalError::Other("let bindings must be a list".to_string()));
        };
        // Simultaneous bindings per SMT-LIB 2.7: evaluate all RHS expressions in outer env.
        let mut child_model = self.model.clone();
        let mut seen = BTreeSet::new();
        for binding in bindings {
            let Sexp::List(items) = binding else {
                return Err(EvalError::Other("malformed let binding".to_string()));
            };
            if items.len() != 2 {
                return Err(EvalError::Other("malformed let binding".to_string()));
            }
            let Sexp::Atom(raw_name) = &items[0] else {
                return Err(EvalError::Other("malformed let binding".to_string()));
            };
            if raw_name.len() >= 2 && raw_name.starts_with('"') && raw_name.ends_with('"') {
                return Err(EvalError::Other(format!(
                    "cannot bind string literal {raw_name:?} in let"
                )));
            }
            let name = canonicalize_smt_symbol(raw_name);
            if name.is_empty() || is_reserved_smt_symbol(raw_name) || is_reserved_smt_symbol(name) {
                return Err(EvalError::Other(format!(
                    "cannot bind reserved symbol or numeral {raw_name:?} in let"
                )));
            }
            if !seen.insert(name.to_string()) {
                return Err(EvalError::Other(format!("duplicate let binding {name:?}")));
            }
            let val = self.eval(&items[1])?;
            child_model.insert(name.to_string(), val);
        }
        let mut child = EvalContext {
            model: child_model,
            unbound: std::mem::take(&mut self.unbound),
        };
        let res = child.eval(&args[1]);
        self.unbound = child.unbound;
        res
    }

    fn eval(&mut self, expr: &Sexp) -> Result<Value, EvalError> {
        let list = match expr {
            Sexp::Atom(a) => return self.eval_atom(a),
            Sexp::List(l) => l,
        };
        let Some(head) = list.first() else {
            return Err(EvalError::Other("empty S-expression".to_string()));
        };
        let Sexp::Atom(op) = head else {
            return Err(EvalError::Other("operator must be a symbol".to_string()));
        };
        let args = &list[1..];

        match op.as_str() {
            "let" => self.eval_let(args),
            "not" => {
                if args.len() != 1 {
                    return Err(EvalError::Other(format!(
                        "not expects 1 argument, got {}",
                        args.len()
                    )));
                }
                Ok(Value::Bool(!self.eval_bool(&args[0])?))
            }
            "and" => {
                if args.len() < 2 {
                    return Err(EvalError::Other(format!(
                        "and expects at least 2 arguments, got {}",
                        args.len()
                    )));
                }
                // Evaluate ALL arguments so unbound vars or type errors are never hidden by short-circuiting.
                let mut res = true;
                let mut first_err = None;
                for a in args {
                    match self.eval_bool(a) {
                        Ok(v) => res = res && v,
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                    }
                }
                if let Some(e) = first_err {
                    return Err(e);
                }
                Ok(Value::Bool(res))
            }
            "or" => {
                if args.len() < 2 {
                    return Err(EvalError::Other(format!(
                        "or expects at least 2 arguments, got {}",
                        args.len()
                    )));
                }
                let mut res = false;
                let mut first_err = None;
                for a in args {
                    match self.eval_bool(a) {
                        Ok(v) => res = res || v,
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                    }
                }
                if let Some(e) = first_err {
                    return Err(e);
                }
                Ok(Value::Bool(res))
            }
            "xor" => {
                if args.len() < 2 {
                    return Err(EvalError::Other(format!(
                        "xor expects at least 2 arguments, got {}",
                        args.len()
                    )));
                }
                let vals = self.eval_all_bools(args)?;
                let res = vals[1..].iter().fold(vals[0], |acc, &v| acc != v);
                Ok(Value::Bool(res))
            }
            "=>" => {
                if args.len() < 2 {
                    return Err(EvalError::Other(format!(
                        "=> expects at least 2 arguments, got {}",
                        args.len()
                    )));
                }
                // Right-associative per SMT-LIB 2.7: (=> a b c) == (=> a (=> b c)).
                let vals = self.eval_all_bools(args)?;
                let mut res = *vals.last().expect("at least 2 args");
                for &v in vals[..vals.len() - 1].iter().rev() {
                    res = (!v) || res;
                }
                Ok(Value::Bool(res))
            }
            "=" => {
                if args.len() < 2 {
                    return Err(EvalError::Other(format!(
                        "= expects at least 2 arguments, got {}",
                        args.len()
                    )));
                }
                let vals = self.eval_all_values(args)?;
                for pair in vals.windows(2) {
                    if !pair[0].equal(&pair[1])? {
                        return Ok(Value::Bool(false));
                    }
                }
                Ok(Value::Bool(true))
            }
            "distinct" => {
                if args.len() < 2 {
                    return Err(EvalError::Other(format!(
                        "distinct expects at least 2 arguments, got {}",
                        args.len()
                    )));
                }
                let vals = self.eval_all_values(args)?;
                for i in 0..vals.len() {
                    for j in (i + 1)..vals.len() {
                        if vals[i].equal(&vals[j])? {
                            return Ok(Value::Bool(false));
                        }
                    }
                }
                Ok(Value::Bool(true))
            }
            "ite" => {
                if args.len() != 3 {
                    return Err(EvalError::Other(format!(
                        "ite expects 3 arguments, got {}",
                        args.len()
                    )));
                }
                let cond_res = self.eval_bool(&args[0]);
                // Evaluate both branches so unbound vars, type errors, and unsupported ops are never swallowed.
                // ONLY DivByZero may be ignored on the untaken branch.
                let then_res = self.eval(&args[1]);
                let else_res = self.eval(&args[2]);
                let cond = cond_res?;
                if !self.unbound.is_empty() {
                    return Err(EvalError::Other(format!(
                        "unbound variables in ite expression: {:?}",
                        self.unbound_list()
                    )));
                }
                if cond {
                    let then_val = then_res?;
                    match else_res {
                        Ok(else_val) => {
                            if else_val.kind() != then_val.kind() {
                                return Err(EvalError::Other(
                                    "ite branch type mismatch".to_string(),
                                ));
                            }
                        }
                        Err(EvalError::DivByZero) => {}
                        Err(e) => return Err(e),
                    }
                    Ok(then_val)
                } else {
                    let else_val = else_res?;
                    match then_res {
                        Ok(then_val) => {
                            if then_val.kind() != else_val.kind() {
                                return Err(EvalError::Other(
                                    "ite branch type mismatch".to_string(),
                                ));
                            }
                        }
                        Err(EvalError::DivByZero) => {}
                        Err(e) => return Err(e),
                    }
                    Ok(else_val)
                }
            }
            "+" => {
                if args.len() < 2 {
                    return Err(EvalError::Other(format!(
                        "+ expects at least 2 arguments, got {}",
                        args.len()
                    )));
                }
                let vals = self.eval_all_ints(args)?;
                let mut acc = BigInt::zero();
                for v in vals {
                    acc += v;
                }
                Ok(Value::Int(acc))
            }
            "-" => {
                if args.is_empty() {
                    return Err(EvalError::Other(
                        "- expects at least 1 argument".to_string(),
                    ));
                }
                let vals = self.eval_all_ints(args)?;
                if vals.len() == 1 {
                    return Ok(Value::Int(-&vals[0]));
                }
                let mut acc = vals[0].clone();
                for v in &vals[1..] {
                    acc -= v;
                }
                Ok(Value::Int(acc))
            }
            "*" => {
                if args.len() < 2 {
                    return Err(EvalError::Other(format!(
                        "* expects at least 2 arguments, got {}",
                        args.len()
                    )));
                }
                let vals = self.eval_all_ints(args)?;
                let mut acc = BigInt::from(1);
                for v in vals {
                    acc *= v;
                }
                Ok(Value::Int(acc))
            }
            "abs" => {
                if args.len() != 1 {
                    return Err(EvalError::Other(format!(
                        "abs expects 1 argument, got {}",
                        args.len()
                    )));
                }
                Ok(Value::Int(self.eval_int(&args[0])?.abs()))
            }
            "div" => {
                if args.len() != 2 {
                    return Err(EvalError::Other(format!(
                        "div expects 2 arguments, got {}",
                        args.len()
                    )));
                }
                let (a, b) = self.eval_two_ints(args)?;
                let (q, _) = euclid_div_mod(&a, &b)?;
                Ok(Value::Int(q))
            }
            "mod" => {
                if args.len() != 2 {
                    return Err(EvalError::Other(format!(
                        "mod expects 2 arguments, got {}",
                        args.len()
                    )));
                }
                let (a, b) = self.eval_two_ints(args)?;
                let (_, r) = euclid_div_mod(&a, &b)?;
                Ok(Value::Int(r))
            }
            "<" | "<=" | ">" | ">=" => {
                if args.len() < 2 {
                    return Err(EvalError::Other(format!(
                        "{op} expects at least 2 arguments, got {}",
                        args.len()
                    )));
                }
                let vals = self.eval_all_ints(args)?;
                for pair in vals.windows(2) {
                    let ok = match op.as_str() {
                        "<" => pair[0] < pair[1],
                        "<=" => pair[0] <= pair[1],
                        ">" => pair[0] > pair[1],
                        ">=" => pair[0] >= pair[1],
                        _ => unreachable!(),
                    };
                    if !ok {
                        return Ok(Value::Bool(false));
                    }
                }
                Ok(Value::Bool(true))
            }
            other => Err(EvalError::Other(format!(
                "unsupported SMT-LIB operator {other:?}"
            ))),
        }
    }
}

/// Exact SMT-LIB 2.7 Euclidean integer division:
/// `a = b * q + r`, with `0 <= r < |b|`.
fn euclid_div_mod(a: &BigInt, b: &BigInt) -> Result<(BigInt, BigInt), EvalError> {
    if b.is_zero() {
        return Err(EvalError::DivByZero);
    }
    let mut q = a / b;
    let mut r = a % b;
    if r.is_negative() {
        if b.is_positive() {
            q -= 1;
            r += b;
        } else {
            q += 1;
            r -= b;
        }
    }
    Ok((q, r))
}

fn is_int_literal(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let bytes = s.as_bytes();
    let start = if bytes[0] == b'-' {
        if bytes.len() == 1 {
            return false;
        }
        1
    } else {
        0
    };
    // SMT-LIB rejects leading zeros on multi-digit numerals.
    if bytes.len() - start > 1 && bytes[start] == b'0' {
        return false;
    }
    bytes[start..].iter().all(|b| b.is_ascii_digit())
}
