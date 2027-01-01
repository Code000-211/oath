package smt

import (
	"errors"
	"fmt"
	"math/big"
	"sort"
)

var errDivByZero = errors.New("division by zero")

const (
	maxSexpDepth  = 512
	maxSexpTokens = 100000
)

// ValueKind distinguishes Bool and Int values in concrete SMT-LIB 2.7 model evaluation.
type ValueKind int

const (
	// ValBool represents a Boolean value.
	ValBool ValueKind = iota + 1
	// ValInt represents an arbitrary-precision integer value.
	ValInt
)

// Value is a typed concrete value in an SMT-LIB 2.7 model.
type Value struct {
	Kind ValueKind
	Bool bool
	Int  *big.Int
}

// BoolVal constructs a Boolean model value.
func BoolVal(b bool) Value {
	return Value{Kind: ValBool, Bool: b}
}

// IntVal constructs an arbitrary-precision integer model value from int64.
func IntVal(n int64) Value {
	return Value{Kind: ValInt, Int: big.NewInt(n)}
}

// BigIntVal constructs an integer model value from a *big.Int (defensively copied).
func BigIntVal(n *big.Int) Value {
	if n == nil {
		return Value{Kind: ValInt, Int: new(big.Int)}
	}
	return Value{Kind: ValInt, Int: new(big.Int).Set(n)}
}

func (v Value) equal(other Value) (bool, error) {
	if v.Kind != other.Kind {
		return false, fmt.Errorf("type mismatch in equality comparison")
	}
	switch v.Kind {
	case ValBool:
		return v.Bool == other.Bool, nil
	case ValInt:
		if v.Int == nil || other.Int == nil {
			return false, fmt.Errorf("nil integer value")
		}
		return v.Int.Cmp(other.Int) == 0, nil
	default:
		return false, fmt.Errorf("invalid value kind")
	}
}

type sexpKind int

const (
	sexpAtom sexpKind = iota
	sexpList
)

type sexp struct {
	kind sexpKind
	atom string
	list []sexp
}

func parseSMTLibExpr(src string) (sexp, error) {
	tokens, err := tokenizeSMTLib(src)
	if err != nil {
		return sexp{}, err
	}
	if len(tokens) == 0 {
		return sexp{}, fmt.Errorf("empty SMT-LIB expression")
	}
	pos := 0
	expr, err := parseSexpNode(tokens, &pos, 0)
	if err != nil {
		return sexp{}, err
	}
	if pos != len(tokens) {
		return sexp{}, fmt.Errorf("unexpected trailing token %q in SMT-LIB expression", tokens[pos])
	}
	return expr, nil
}

func tokenizeSMTLib(src string) ([]string, error) {
	var tokens []string
	i := 0
	n := len(src)
	for i < n {
		c := src[i]
		// Skip whitespace.
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		// Skip SMT-LIB line comments.
		if c == ';' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if len(tokens) >= maxSexpTokens {
			return nil, fmt.Errorf("SMT-LIB token limit (%d) exceeded", maxSexpTokens)
		}
		if c == '(' || c == ')' {
			tokens = append(tokens, string(c))
			i++
			continue
		}
		// Quoted symbol |...|.
		if c == '|' {
			start := i + 1
			i++
			for i < n && src[i] != '|' {
				if src[i] == '\\' {
					return nil, fmt.Errorf("invalid backslash inside quoted SMT-LIB symbol")
				}
				i++
			}
			if i >= n {
				return nil, fmt.Errorf("unterminated quoted SMT-LIB symbol")
			}
			if i == start {
				return nil, fmt.Errorf("empty quoted SMT-LIB symbol")
			}
			tokens = append(tokens, "|"+src[start:i]+"|")
			i++
			continue
		}
		// String literal "..." (SMT-LIB 2.7 escapes quotes as "").
		if c == '"' {
			start := i
			i++
			closed := false
			for i < n {
				if src[i] == '"' {
					if i+1 < n && src[i+1] == '"' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated SMT-LIB string literal")
			}
			tokens = append(tokens, src[start:i])
			continue
		}
		// Regular atom / numeral / operator.
		start := i
		for i < n {
			ch := src[i]
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '(' || ch == ')' || ch == ';' || ch == '|' || ch == '"' {
				break
			}
			i++
		}
		tokens = append(tokens, src[start:i])
	}
	return tokens, nil
}

func parseSexpNode(tokens []string, pos *int, depth int) (sexp, error) {
	if depth > maxSexpDepth {
		return sexp{}, fmt.Errorf("SMT-LIB nesting depth limit (%d) exceeded", maxSexpDepth)
	}
	if *pos >= len(tokens) {
		return sexp{}, fmt.Errorf("unexpected end of SMT-LIB expression")
	}
	tok := tokens[*pos]
	*pos++
	if tok == ")" {
		return sexp{}, fmt.Errorf("unexpected ')' in SMT-LIB expression")
	}
	if tok != "(" {
		return sexp{kind: sexpAtom, atom: tok}, nil
	}
	var list []sexp
	for {
		if *pos >= len(tokens) {
			return sexp{}, fmt.Errorf("unterminated '(' in SMT-LIB expression")
		}
		if tokens[*pos] == ")" {
			*pos++
			if len(list) == 0 {
				return sexp{}, fmt.Errorf("empty S-expression '()' is invalid")
			}
			return sexp{kind: sexpList, list: list}, nil
		}
		child, err := parseSexpNode(tokens, pos, depth+1)
		if err != nil {
			return sexp{}, err
		}
		list = append(list, child)
	}
}

type evalContext struct {
	model   map[string]Value
	unbound map[string]bool
}

func canonicalizeSMTSymbol(sym string) string {
	if len(sym) >= 2 && sym[0] == '|' && sym[len(sym)-1] == '|' {
		return sym[1 : len(sym)-1]
	}
	return sym
}

func canonicalizeModel(model map[string]Value) (map[string]Value, error) {
	if len(model) == 0 {
		return map[string]Value{}, nil
	}
	canon := make(map[string]Value, len(model))
	origKeys := make(map[string]string, len(model))
	// Sort keys for deterministic conflict error messages.
	keys := make([]string, 0, len(model))
	for k := range model {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ck := canonicalizeSMTSymbol(k)
		if ck == "" {
			return nil, fmt.Errorf("empty symbol %q in model", k)
		}
		if prev, exists := origKeys[ck]; exists {
			return nil, fmt.Errorf("conflicting model entries for symbol %q (%q and %q)", ck, prev, k)
		}
		origKeys[ck] = k
		canon[ck] = model[k]
	}
	return canon, nil
}

func isReservedSMTSymbol(name string) bool {
	switch name {
	case "true", "false", "let", "forall", "exists", "match", "par", "_", "!", "as",
		"and", "or", "not", "xor", "=>", "=", "distinct", "ite",
		"+", "-", "*", "div", "mod", "abs", "<", "<=", ">", ">=",
		"assert", "check-sat", "declare-fun", "declare-const", "define-fun",
		"exit", "get-model", "set-logic", "set-option", "push", "pop", "reset", "echo":
		return true
	}
	if isIntLiteral(name) {
		return true
	}
	// Also reject leading-zero unsigned numerals (e.g. "01").
	allDigits := len(name) > 0
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			allDigits = false
			break
		}
	}
	return allDigits
}

func (ec *evalContext) lookup(sym string) (Value, error) {
	canon := canonicalizeSMTSymbol(sym)
	v, ok := ec.model[canon]
	if !ok {
		ec.unbound[canon] = true
		return Value{}, fmt.Errorf("unbound variable %q", canon)
	}
	if v.Kind == ValInt && v.Int == nil {
		return Value{}, fmt.Errorf("variable %q has nil integer value", canon)
	}
	return v, nil
}

func (ec *evalContext) unboundList() []string {
	if len(ec.unbound) == 0 {
		return nil
	}
	out := make([]string, 0, len(ec.unbound))
	for k := range ec.unbound {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (ec *evalContext) eval(expr sexp) (Value, error) {
	if expr.kind == sexpAtom {
		return ec.evalAtom(expr.atom)
	}
	if len(expr.list) == 0 {
		return Value{}, fmt.Errorf("empty S-expression")
	}
	head := expr.list[0]
	if head.kind != sexpAtom {
		return Value{}, fmt.Errorf("operator must be a symbol")
	}
	op := head.atom
	args := expr.list[1:]

	switch op {
	case "let":
		return ec.evalLet(args)
	case "not":
		if len(args) != 1 {
			return Value{}, fmt.Errorf("not expects 1 argument, got %d", len(args))
		}
		v, err := ec.evalBool(args[0])
		if err != nil {
			return Value{}, err
		}
		return BoolVal(!v), nil
	case "and":
		if len(args) < 2 {
			return Value{}, fmt.Errorf("and expects at least 2 arguments, got %d", len(args))
		}
		// Evaluate ALL arguments so unbound vars or type errors are never hidden by short-circuiting.
		res := true
		var firstErr error
		for _, a := range args {
			v, err := ec.evalBool(a)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			res = res && v
		}
		if firstErr != nil {
			return Value{}, firstErr
		}
		return BoolVal(res), nil
	case "or":
		if len(args) < 2 {
			return Value{}, fmt.Errorf("or expects at least 2 arguments, got %d", len(args))
		}
		// Evaluate ALL arguments so unbound vars or type errors are never hidden by short-circuiting.
		res := false
		var firstErr error
		for _, a := range args {
			v, err := ec.evalBool(a)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			res = res || v
		}
		if firstErr != nil {
			return Value{}, firstErr
		}
		return BoolVal(res), nil
	case "xor":
		if len(args) < 2 {
			return Value{}, fmt.Errorf("xor expects at least 2 arguments, got %d", len(args))
		}
		vals, err := ec.evalAllBools(args)
		if err != nil {
			return Value{}, err
		}
		res := vals[0]
		for _, v := range vals[1:] {
			res = (res != v)
		}
		return BoolVal(res), nil
	case "=>":
		if len(args) < 2 {
			return Value{}, fmt.Errorf("=> expects at least 2 arguments, got %d", len(args))
		}
		// Right-associative per SMT-LIB 2.7: (=> a b c) == (=> a (=> b c)).
		vals, err := ec.evalAllBools(args)
		if err != nil {
			return Value{}, err
		}
		res := vals[len(vals)-1]
		for i := len(vals) - 2; i >= 0; i-- {
			res = (!vals[i]) || res
		}
		return BoolVal(res), nil
	case "=":
		if len(args) < 2 {
			return Value{}, fmt.Errorf("= expects at least 2 arguments, got %d", len(args))
		}
		vals, err := ec.evalAllValues(args)
		if err != nil {
			return Value{}, err
		}
		for i := 0; i < len(vals)-1; i++ {
			eq, err := vals[i].equal(vals[i+1])
			if err != nil {
				return Value{}, err
			}
			if !eq {
				return BoolVal(false), nil
			}
		}
		return BoolVal(true), nil
	case "distinct":
		if len(args) < 2 {
			return Value{}, fmt.Errorf("distinct expects at least 2 arguments, got %d", len(args))
		}
		vals, err := ec.evalAllValues(args)
		if err != nil {
			return Value{}, err
		}
		for i := 0; i < len(vals); i++ {
			for j := i + 1; j < len(vals); j++ {
				eq, err := vals[i].equal(vals[j])
				if err != nil {
					return Value{}, err
				}
				if eq {
					return BoolVal(false), nil
				}
			}
		}
		return BoolVal(true), nil
	case "ite":
		if len(args) != 3 {
			return Value{}, fmt.Errorf("ite expects 3 arguments, got %d", len(args))
		}
		cond, condErr := ec.evalBool(args[0])
		// Evaluate both branches so unbound vars, type errors, and unsupported ops are never swallowed.
		// ONLY errDivByZero may be ignored on the untaken branch.
		thenVal, thenErr := ec.eval(args[1])
		elseVal, elseErr := ec.eval(args[2])
		if condErr != nil {
			return Value{}, condErr
		}
		if len(ec.unbound) > 0 {
			return Value{}, fmt.Errorf("unbound variables in ite expression: %v", ec.unboundList())
		}
		if cond {
			if thenErr != nil {
				return Value{}, thenErr
			}
			if elseErr != nil && !errors.Is(elseErr, errDivByZero) {
				return Value{}, elseErr
			}
			if elseErr == nil && elseVal.Kind != thenVal.Kind {
				return Value{}, fmt.Errorf("ite branch type mismatch")
			}
			return thenVal, nil
		}
		if elseErr != nil {
			return Value{}, elseErr
		}
		if thenErr != nil && !errors.Is(thenErr, errDivByZero) {
			return Value{}, thenErr
		}
		if thenErr == nil && thenVal.Kind != elseVal.Kind {
			return Value{}, fmt.Errorf("ite branch type mismatch")
		}
		return elseVal, nil
	case "+":
		if len(args) < 2 {
			return Value{}, fmt.Errorf("+ expects at least 2 arguments, got %d", len(args))
		}
		vals, err := ec.evalAllInts(args)
		if err != nil {
			return Value{}, err
		}
		acc := new(big.Int)
		for _, v := range vals {
			acc.Add(acc, v)
		}
		return BigIntVal(acc), nil
	case "-":
		if len(args) < 1 {
			return Value{}, fmt.Errorf("- expects at least 1 argument")
		}
		vals, err := ec.evalAllInts(args)
		if err != nil {
			return Value{}, err
		}
		if len(vals) == 1 {
			return BigIntVal(new(big.Int).Neg(vals[0])), nil
		}
		acc := new(big.Int).Set(vals[0])
		for _, v := range vals[1:] {
			acc.Sub(acc, v)
		}
		return BigIntVal(acc), nil
	case "*":
		if len(args) < 2 {
			return Value{}, fmt.Errorf("* expects at least 2 arguments, got %d", len(args))
		}
		vals, err := ec.evalAllInts(args)
		if err != nil {
			return Value{}, err
		}
		acc := big.NewInt(1)
		for _, v := range vals {
			acc.Mul(acc, v)
		}
		return BigIntVal(acc), nil
	case "abs":
		if len(args) != 1 {
			return Value{}, fmt.Errorf("abs expects 1 argument, got %d", len(args))
		}
		v, err := ec.evalInt(args[0])
		if err != nil {
			return Value{}, err
		}
		return BigIntVal(new(big.Int).Abs(v)), nil
	case "div":
		if len(args) != 2 {
			return Value{}, fmt.Errorf("div expects 2 arguments, got %d", len(args))
		}
		a, b, err := ec.evalTwoInts(args)
		if err != nil {
			return Value{}, err
		}
		q, _, err := euclidDivMod(a, b)
		if err != nil {
			return Value{}, err
		}
		return BigIntVal(q), nil
	case "mod":
		if len(args) != 2 {
			return Value{}, fmt.Errorf("mod expects 2 arguments, got %d", len(args))
		}
		a, b, err := ec.evalTwoInts(args)
		if err != nil {
			return Value{}, err
		}
		_, r, err := euclidDivMod(a, b)
		if err != nil {
			return Value{}, err
		}
		return BigIntVal(r), nil
	case "<", "<=", ">", ">=":
		if len(args) < 2 {
			return Value{}, fmt.Errorf("%s expects at least 2 arguments, got %d", op, len(args))
		}
		vals, err := ec.evalAllInts(args)
		if err != nil {
			return Value{}, err
		}
		for i := 0; i < len(vals)-1; i++ {
			cmp := vals[i].Cmp(vals[i+1])
			ok := false
			switch op {
			case "<":
				ok = cmp < 0
			case "<=":
				ok = cmp <= 0
			case ">":
				ok = cmp > 0
			case ">=":
				ok = cmp >= 0
			}
			if !ok {
				return BoolVal(false), nil
			}
		}
		return BoolVal(true), nil
	default:
		return Value{}, fmt.Errorf("unsupported SMT-LIB operator %q", op)
	}
}

func (ec *evalContext) evalLet(args []sexp) (Value, error) {
	if len(args) != 2 {
		return Value{}, fmt.Errorf("let expects 2 arguments (bindings body), got %d", len(args))
	}
	if args[0].kind != sexpList {
		return Value{}, fmt.Errorf("let bindings must be a list")
	}
	// Simultaneous bindings per SMT-LIB 2.7: evaluate all RHS expressions in outer env.
	childModel := make(map[string]Value, len(ec.model)+len(args[0].list))
	for k, v := range ec.model {
		childModel[k] = v
	}
	seen := make(map[string]bool, len(args[0].list))
	for _, binding := range args[0].list {
		if binding.kind != sexpList || len(binding.list) != 2 || binding.list[0].kind != sexpAtom {
			return Value{}, fmt.Errorf("malformed let binding")
		}
		rawName := binding.list[0].atom
		if len(rawName) >= 2 && rawName[0] == '"' && rawName[len(rawName)-1] == '"' {
			return Value{}, fmt.Errorf("cannot bind string literal %q in let", rawName)
		}
		name := canonicalizeSMTSymbol(rawName)
		if name == "" || isReservedSMTSymbol(rawName) || isReservedSMTSymbol(name) {
			return Value{}, fmt.Errorf("cannot bind reserved symbol or numeral %q in let", rawName)
		}
		if seen[name] {
			return Value{}, fmt.Errorf("duplicate let binding %q", name)
		}
		seen[name] = true
		val, err := ec.eval(binding.list[1])
		if err != nil {
			return Value{}, err
		}
		childModel[name] = val
	}
	child := &evalContext{
		model:   childModel,
		unbound: ec.unbound,
	}
	return child.eval(args[1])
}

func (ec *evalContext) evalAtom(atom string) (Value, error) {
	switch atom {
	case "true":
		return BoolVal(true), nil
	case "false":
		return BoolVal(false), nil
	}
	// Reject bare string literals in Bool/Int expressions.
	if len(atom) >= 2 && atom[0] == '"' && atom[len(atom)-1] == '"' {
		return Value{}, fmt.Errorf("unexpected string literal %q in Bool/Int expression", atom)
	}
	// Quoted symbol |foo| canonicalizes to foo.
	if len(atom) >= 2 && atom[0] == '|' && atom[len(atom)-1] == '|' {
		return ec.lookup(atom)
	}
	if isIntLiteral(atom) {
		n, ok := new(big.Int).SetString(atom, 10)
		if !ok {
			return Value{}, fmt.Errorf("invalid integer literal %q", atom)
		}
		return BigIntVal(n), nil
	}
	return ec.lookup(atom)
}

func (ec *evalContext) evalBool(expr sexp) (bool, error) {
	v, err := ec.eval(expr)
	if err != nil {
		return false, err
	}
	if v.Kind != ValBool {
		return false, fmt.Errorf("expected Bool value, got Int")
	}
	return v.Bool, nil
}

func (ec *evalContext) evalInt(expr sexp) (*big.Int, error) {
	v, err := ec.eval(expr)
	if err != nil {
		return nil, err
	}
	if v.Kind != ValInt || v.Int == nil {
		return nil, fmt.Errorf("expected Int value, got Bool")
	}
	return v.Int, nil
}

func (ec *evalContext) evalTwoInts(args []sexp) (*big.Int, *big.Int, error) {
	vals, err := ec.evalAllInts(args)
	if err != nil {
		return nil, nil, err
	}
	return vals[0], vals[1], nil
}

func (ec *evalContext) evalAllValues(args []sexp) ([]Value, error) {
	vals := make([]Value, 0, len(args))
	var firstErr error
	for _, a := range args {
		v, err := ec.eval(a)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		vals = append(vals, v)
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return vals, nil
}

func (ec *evalContext) evalAllBools(args []sexp) ([]bool, error) {
	vals := make([]bool, 0, len(args))
	var firstErr error
	for _, a := range args {
		v, err := ec.evalBool(a)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		vals = append(vals, v)
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return vals, nil
}

func (ec *evalContext) evalAllInts(args []sexp) ([]*big.Int, error) {
	vals := make([]*big.Int, 0, len(args))
	var firstErr error
	for _, a := range args {
		v, err := ec.evalInt(a)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		vals = append(vals, v)
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return vals, nil
}

// euclidDivMod implements exact SMT-LIB 2.7 Euclidean integer division:
//
//	a = b * q + r, with 0 <= r < |b|.
func euclidDivMod(a, b *big.Int) (*big.Int, *big.Int, error) {
	if b.Sign() == 0 {
		return nil, nil, errDivByZero
	}
	q := new(big.Int)
	r := new(big.Int)
	q.QuoRem(a, b, r)
	if r.Sign() < 0 {
		if b.Sign() > 0 {
			q.Sub(q, big.NewInt(1))
			r.Add(r, b)
		} else {
			q.Add(q, big.NewInt(1))
			r.Sub(r, b)
		}
	}
	return q, r, nil
}

func isIntLiteral(s string) bool {
	if s == "" {
		return false
	}
	start := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		start = 1
	}
	// SMT-LIB rejects leading zeros on multi-digit numerals.
	if len(s)-start > 1 && s[start] == '0' {
		return false
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
