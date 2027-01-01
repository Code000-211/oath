package projectrules

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Code000-211/oath/pkg/oath"
)

// RuleIDCargoVersionBump identifies the opt-in Moebius coordinated Cargo version-bump rule (R25).
const RuleIDCargoVersionBump = "cargo-coordinated-version-bump/v1"

// RuleDecision reports whether a project-specific rule authorized a narrow change class.
type RuleDecision struct {
	RuleID        string          `json:"rule_id"`
	Allowed       bool            `json:"allowed"`
	Status        oath.GateStatus `json:"status"`
	ReasonCode    string          `json:"reason_code"`
	Detail        string          `json:"detail"`
	OldVersion    string          `json:"old_version,omitempty"`
	NewVersion    string          `json:"new_version,omitempty"`
	UpdatedCrates []string        `json:"updated_crates,omitempty"`
}

// EvaluateCargoVersionBump verifies the opt-in coordinated Cargo version-bump pattern (R25).
// Active ONLY when enabled == true; otherwise returns blocked as a standard control change.
func EvaluateCargoVersionBump(
	enabled bool,
	diff []oath.GitDiffEntry,
	oldCargoToml, newCargoToml, oldCargoLock, newCargoLock []byte,
) (*RuleDecision, error) {
	if !enabled {
		return &RuleDecision{
			RuleID:     RuleIDCargoVersionBump,
			Allowed:    false,
			Status:     oath.StatusReviewRequired,
			ReasonCode: oath.ReasonControlChangeUnapproved,
			Detail:     "coordinated Cargo version-bump rule is not opted in; treating as standard control change",
		}, nil
	}

	// Verify exact diff set: ONLY modified Cargo.toml and Cargo.lock (no split edits, no mixed edits, no symlinks/mode changes).
	if len(diff) == 0 {
		return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, "empty diff cannot satisfy coordinated Cargo version-bump rule"), nil
	}
	sawToml, sawLock := false, false
	for _, d := range diff {
		path := d.NewPath
		if path == "" {
			path = d.OldPath
		}
		if d.SymlinkTarget != "" || d.NewMode == "120000" || d.OldMode == "120000" {
			return reject(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("symlink prohibited in Cargo version bump: %q", path)), nil
		}
		if d.Status != "M" || (d.OldMode != "" && d.NewMode != "" && d.OldMode != d.NewMode) {
			return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, fmt.Sprintf("non-modification change %q on %q disqualifies coordinated version bump", d.Status, path)), nil
		}
		switch path {
		case "Cargo.toml":
			sawToml = true
		case "Cargo.lock":
			sawLock = true
		default:
			return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, fmt.Sprintf("mixed control/source change %q outside {Cargo.toml, Cargo.lock}", path)), nil
		}
	}
	if !sawToml || !sawLock {
		return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, "split edit rejected: both Cargo.toml and Cargo.lock must be updated together"), nil
	}

	oldToml, err := parseTOML(string(oldCargoToml))
	if err != nil {
		return reject(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid old Cargo.toml: %v", err)), nil
	}
	newToml, err := parseTOML(string(newCargoToml))
	if err != nil {
		return reject(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid new Cargo.toml: %v", err)), nil
	}
	oldLock, err := parseTOML(string(oldCargoLock))
	if err != nil {
		return reject(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid old Cargo.lock: %v", err)), nil
	}
	newLock, err := parseTOML(string(newCargoLock))
	if err != nil {
		return reject(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid new Cargo.lock: %v", err)), nil
	}

	// Verify workspace.package.version exists and genuinely changed.
	oldVer, okOld := oldToml.getString("workspace.package", "version")
	newVer, okNew := newToml.getString("workspace.package", "version")
	if !okOld || !okNew || !isValidVersion(oldVer) || !isValidVersion(newVer) {
		return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, "missing or invalid workspace.package.version"), nil
	}
	if oldVer == newVer {
		return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, "workspace.package.version did not change"), nil
	}

	// Check every top-level table in Cargo.toml.
	allTomlTables := unionKeys(oldToml.tables, newToml.tables)
	localCrateNames := make(map[string]bool)
	for _, tbl := range allTomlTables {
		oldKV := oldToml.tables[tbl]
		newKV := newToml.tables[tbl]
		switch tbl {
		case "workspace.package":
			if err := verifyTableOnlyVersionChanged(tbl, oldKV, newKV, oldVer, newVer, true); err != nil {
				return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, err.Error()), nil
			}
		case "package":
			if len(oldKV) > 0 || len(newKV) > 0 {
				if err := verifyTableOnlyVersionChanged(tbl, oldKV, newKV, oldVer, newVer, false); err != nil {
					return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, err.Error()), nil
				}
				if name, ok := oldKV["name"]; ok {
					localCrateNames[unquoteTOML(name)] = true
				}
			}
		case "workspace.dependencies", "dependencies", "dev-dependencies", "build-dependencies":
			localNames, err := verifyDepsTable(tbl, oldKV, newKV, oldVer, newVer)
			if err != nil {
				return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, err.Error()), nil
			}
			for _, ln := range localNames {
				localCrateNames[ln] = true
			}
		default:
			// Workspace resolver, members, build scripts, profile, patch, replace, etc. MUST stay 100% identical!
			if !mapsEqual(oldKV, newKV) {
				return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, fmt.Sprintf("Cargo.toml table [%s] modified outside coordinated version bump", tbl)), nil
			}
		}
	}

	// Check Cargo.toml root keys (e.g. build = ...).
	if !mapsEqual(oldToml.tables[""], newToml.tables[""]) {
		return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, "Cargo.toml root control keys modified"), nil
	}

	// Verify Cargo.lock root keys (e.g., version = 3/4) and metadata checksums unchanged.
	if !mapsEqual(oldLock.tables[""], newLock.tables[""]) {
		return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, "Cargo.lock header/version modified"), nil
	}
	if !mapsEqual(oldLock.tables["metadata"], newLock.tables["metadata"]) {
		return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, "Cargo.lock metadata/checksums modified"), nil
	}
	// Reject any unexpected tables in Cargo.lock.
	for _, tbl := range unionKeys(oldLock.tables, newLock.tables) {
		if tbl != "" && tbl != "metadata" {
			return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, fmt.Sprintf("unexpected Cargo.lock table [%s] modified", tbl)), nil
		}
	}

	// Verify Cargo.lock [[package]] entries.
	oldPkgs := oldLock.arrays["package"]
	newPkgs := newLock.arrays["package"]
	if len(oldPkgs) == 0 || len(oldPkgs) != len(newPkgs) {
		return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, "Cargo.lock package count changed"), nil
	}

	// Map by unique package identity: name + "\x00" + source (never confuse local vs third-party).
	oldByKey := make(map[string]map[string]string, len(oldPkgs))
	for _, p := range oldPkgs {
		name := unquoteTOML(p["name"])
		source := unquoteTOML(p["source"])
		if name == "" {
			return reject(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "Cargo.lock package missing name"), nil
		}
		key := name + "\x00" + source
		if source != "" {
			// Include version for multi-version third-party crates.
			key += "\x00" + unquoteTOML(p["version"])
		}
		if _, dup := oldByKey[key]; dup {
			return reject(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("duplicate Cargo.lock package key for %q", name)), nil
		}
		oldByKey[key] = p
	}

	var updatedCrates []string
	matchedOld := make(map[string]bool, len(oldByKey))
	for _, np := range newPkgs {
		name := unquoteTOML(np["name"])
		source := unquoteTOML(np["source"])
		nVer := unquoteTOML(np["version"])
		if name == "" {
			return reject(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "Cargo.lock package missing name"), nil
		}
		key := name + "\x00" + source
		if source != "" {
			key += "\x00" + nVer
		}
		op, ok := oldByKey[key]
		if !ok {
			return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, fmt.Sprintf("Cargo.lock package %q identity, source, or third-party version altered", name)), nil
		}
		matchedOld[key] = true

		// Third-party packages (source != "" or checksum != "") must be 100% identical!
		_, oldHasChecksum := op["checksum"]
		_, newHasChecksum := np["checksum"]
		isLocal := source == "" && !oldHasChecksum && !newHasChecksum
		if !isLocal {
			if !mapsEqual(op, np) {
				return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, fmt.Sprintf("third-party Cargo.lock entry %q modified (checksum, version, source, or deps)", name)), nil
			}
			continue
		}

		// Local workspace package: name, source, checksum, dependencies MUST be identical;
		// version must either bump oldVer -> newVer OR remain unchanged if not a workspace-bumped crate.
		oVer := unquoteTOML(op["version"])
		if err := verifyTableOnlyVersionChanged("Cargo.lock:"+name, op, np, oldVer, newVer, localCrateNames[name]); err != nil {
			return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, err.Error()), nil
		}
		if oVer == oldVer && nVer == newVer {
			updatedCrates = append(updatedCrates, name)
		}
	}
	if len(matchedOld) != len(oldByKey) {
		return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, "Cargo.lock package removed or renamed"), nil
	}
	if len(updatedCrates) == 0 {
		return reject(oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved, "no matching local Cargo.lock entries bumped to match workspace.package.version"), nil
	}
	sort.Strings(updatedCrates)

	return &RuleDecision{
		RuleID:        RuleIDCargoVersionBump,
		Allowed:       true,
		Status:        oath.StatusEligible,
		ReasonCode:    oath.ReasonOK,
		Detail:        fmt.Sprintf("verified coordinated Cargo version bump %s -> %s across %d local crate(s)", oldVer, newVer, len(updatedCrates)),
		OldVersion:    oldVer,
		NewVersion:    newVer,
		UpdatedCrates: updatedCrates,
	}, nil
}

func reject(status oath.GateStatus, code, detail string) *RuleDecision {
	return &RuleDecision{
		RuleID:     RuleIDCargoVersionBump,
		Allowed:    false,
		Status:     status,
		ReasonCode: oath.SafeReasonCode(code),
		Detail:     detail,
	}
}

func verifyTableOnlyVersionChanged(name string, oldKV, newKV map[string]string, oldVer, newVer string, mustChange bool) error {
	keys := unionMaps(oldKV, newKV)
	changed := false
	for _, k := range keys {
		ov, okO := oldKV[k]
		nv, okN := newKV[k]
		if k == "version" {
			if !okO || !okN {
				return fmt.Errorf("%s version key added or removed", name)
			}
			uOld := unquoteTOML(ov)
			uNew := unquoteTOML(nv)
			if uOld != uNew {
				if uOld != oldVer || uNew != newVer {
					return fmt.Errorf("%s version change %s -> %s does not match workspace bump %s -> %s", name, uOld, uNew, oldVer, newVer)
				}
				changed = true
			}
			continue
		}
		if okO != okN || ov != nv {
			return fmt.Errorf("%s field %q modified outside version bump", name, k)
		}
	}
	if mustChange && !changed {
		return fmt.Errorf("%s version was not updated %s -> %s", name, oldVer, newVer)
	}
	return nil
}

func verifyDepsTable(tbl string, oldKV, newKV map[string]string, oldVer, newVer string) ([]string, error) {
	var localNames []string
	for _, dep := range unionMaps(oldKV, newKV) {
		ov, okO := oldKV[dep]
		nv, okN := newKV[dep]
		if okO != okN {
			return nil, fmt.Errorf("[%s] dependency %q added or removed", tbl, dep)
		}
		if ov == nv {
			// Check if unchanged entry is a local path dep with version matching workspace.
			if inline, err := parseInlineTable(ov); err == nil {
				if _, hasPath := inline["path"]; hasPath {
					localNames = append(localNames, dep)
					if v, hasV := inline["version"]; hasV && unquoteTOML(v) == oldVer {
						return nil, fmt.Errorf("[%s] local dependency %q version stayed %s instead of bumping to %s", tbl, dep, oldVer, newVer)
					}
				}
			}
			continue
		}
		// Changed dependency MUST be a local path dependency updating ONLY its version oldVer -> newVer.
		oldInline, errO := parseInlineTable(ov)
		newInline, errN := parseInlineTable(nv)
		if errO != nil || errN != nil {
			return nil, fmt.Errorf("[%s] third-party or non-inline dependency %q modified", tbl, dep)
		}
		if _, hasPathO := oldInline["path"]; !hasPathO {
			return nil, fmt.Errorf("[%s] third-party dependency %q (no path) modified", tbl, dep)
		}
		if _, hasPathN := newInline["path"]; !hasPathN {
			return nil, fmt.Errorf("[%s] local dependency %q path removed", tbl, dep)
		}
		if err := verifyTableOnlyVersionChanged(tbl+"."+dep, oldInline, newInline, oldVer, newVer, true); err != nil {
			return nil, err
		}
		localNames = append(localNames, dep)
	}
	return localNames, nil
}

// --- Pure-Go structural TOML parser (subset covering Cargo.toml & Cargo.lock) ---

type tomlDoc struct {
	tables map[string]map[string]string
	arrays map[string][]map[string]string
}

func (d *tomlDoc) getString(table, key string) (string, bool) {
	t := d.tables[table]
	if t == nil {
		return "", false
	}
	v, ok := t[key]
	if !ok {
		return "", false
	}
	return unquoteTOML(v), true
}

func parseTOML(src string) (*tomlDoc, error) {
	doc := &tomlDoc{
		tables: map[string]map[string]string{"": {}},
		arrays: make(map[string][]map[string]string),
	}
	curTable := ""
	var curArray map[string]string
	lines := strings.Split(src, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(stripTOMLComment(lines[i]))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			name := strings.TrimSpace(line[2 : len(line)-2])
			if name == "" {
				return nil, fmt.Errorf("line %d: empty array table name", i+1)
			}
			curTable = ""
			curArray = make(map[string]string)
			doc.arrays[name] = append(doc.arrays[name], curArray)
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := strings.TrimSpace(line[1 : len(line)-1])
			if name == "" {
				return nil, fmt.Errorf("line %d: empty table name", i+1)
			}
			curTable = name
			curArray = nil
			if doc.tables[curTable] == nil {
				doc.tables[curTable] = make(map[string]string)
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("line %d: expected key = value, got %q", i+1, line)
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		// Collect multi-line arrays ([ ... ]).
		if strings.HasPrefix(val, "[") && !hasBalancedBrackets(val) {
			var b strings.Builder
			b.WriteString(val)
			for i+1 < len(lines) {
				i++
				next := strings.TrimSpace(stripTOMLComment(lines[i]))
				if next == "" {
					continue
				}
				b.WriteByte(' ')
				b.WriteString(next)
				if hasBalancedBrackets(b.String()) {
					break
				}
			}
			val = b.String()
		}
		val = normalizeTOMLValue(val)
		target := curArray
		if target == nil {
			target = doc.tables[curTable]
		}
		if _, dup := target[key]; dup {
			return nil, fmt.Errorf("line %d: duplicate TOML key %q", i+1, key)
		}
		target[key] = val
	}
	return doc, nil
}

func parseInlineTable(raw string) (map[string]string, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return nil, fmt.Errorf("not an inline table")
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	out := make(map[string]string)
	if inner == "" {
		return out, nil
	}
	parts := splitTopLevelComma(inner)
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("invalid inline table entry %q", part)
		}
		k := strings.TrimSpace(part[:eq])
		v := normalizeTOMLValue(strings.TrimSpace(part[eq+1:]))
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("duplicate inline table key %q", k)
		}
		out[k] = v
	}
	return out, nil
}

func stripTOMLComment(line string) string {
	inBasic, inLit := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && inBasic {
			i++
			continue
		}
		if c == '"' && !inLit {
			inBasic = !inBasic
			continue
		}
		if c == '\'' && !inBasic {
			inLit = !inLit
			continue
		}
		if c == '#' && !inBasic && !inLit {
			return line[:i]
		}
	}
	return line
}

func hasBalancedBrackets(s string) bool {
	depth := 0
	inBasic, inLit := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && inBasic {
			i++
			continue
		}
		if c == '"' && !inLit {
			inBasic = !inBasic
			continue
		}
		if c == '\'' && !inBasic {
			inLit = !inLit
			continue
		}
		if inBasic || inLit {
			continue
		}
		if c == '[' {
			depth++
		} else if c == ']' {
			depth--
		}
	}
	return depth == 0
}

func splitTopLevelComma(s string) []string {
	var out []string
	var cur strings.Builder
	depth := 0
	inBasic, inLit := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && inBasic {
			cur.WriteByte(c)
			if i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			}
			continue
		}
		if c == '"' && !inLit {
			inBasic = !inBasic
		} else if c == '\'' && !inBasic {
			inLit = !inLit
		} else if !inBasic && !inLit {
			if c == '[' || c == '{' {
				depth++
			} else if c == ']' || c == '}' {
				depth--
			} else if c == ',' && depth == 0 {
				out = append(out, cur.String())
				cur.Reset()
				continue
			}
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func normalizeTOMLValue(v string) string {
	// Collapse redundant whitespace outside quotes for clean structural equality.
	var b strings.Builder
	inBasic, inLit := false, false
	prevSpace := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '\\' && inBasic {
			b.WriteByte(c)
			if i+1 < len(v) {
				i++
				b.WriteByte(v[i])
			}
			prevSpace = false
			continue
		}
		if c == '"' && !inLit {
			inBasic = !inBasic
			b.WriteByte(c)
			prevSpace = false
			continue
		}
		if c == '\'' && !inBasic {
			inLit = !inLit
			b.WriteByte(c)
			prevSpace = false
			continue
		}
		if !inBasic && !inLit && (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		prevSpace = false
		b.WriteByte(c)
	}
	return strings.TrimSpace(b.String())
}

func unquoteTOML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func isValidVersion(v string) bool {
	if v == "" || strings.ContainsAny(v, " \t\r\n") {
		return false
	}
	// Accept semver-like strings: digits, dots, optional -prerelease / +build.
	return strings.Contains(v, ".")
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

func unionMaps(a, b map[string]string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	for k := range a {
		seen[k] = true
	}
	for k := range b {
		seen[k] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func unionKeys(a, b map[string]map[string]string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	for k := range a {
		seen[k] = true
	}
	for k := range b {
		seen[k] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
