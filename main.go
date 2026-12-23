// verify-cli/main.go — 完美版（重构 + E1-E5 + B2 + C1）
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ==== 冻结退出码（红线，一个都不能改）====
const (
	ExitPass              = 0
	ExitIncomplete        = 1
	ExitHashBroken        = 2
	ExitBadSignature      = 3
	ExitEvidenceViolation = 4
	ExitCoverageGap       = 5
)

// ==== 数据结构 ====

type Manifest struct {
	SchemaVersion   string            `json:"schema_version"`
	SnapshotHash    string            `json:"snapshot_hash"`
	Signer          string            `json:"signer"`
	Harness         []string          `json:"harness"`
	HarnessVersions map[string]string `json:"harness_versions"`
	GeneratedAt     string            `json:"generated_at"`
	PackVersion     string            `json:"pack_version"`
}

type Finding struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	Path         string `json:"path,omitempty"`
	Line         int    `json:"line,omitempty"`
	Severity     string `json:"severity,omitempty"`
	Title        string `json:"title,omitempty"`
	EvidenceRef  string `json:"evidence_ref,omitempty"`
	EvidenceHash string `json:"evidence_hash,omitempty"`
	MissingFact  string `json:"missing_fact,omitempty"`
	RejectReason string `json:"reject_reason,omitempty"`
}

type CoverageLedger struct {
	SchemaVersion string    `json:"schema_version"`
	Surfaces      []Surface `json:"surfaces"`
	Summary       Summary   `json:"summary"`
}

type Surface struct {
	ID             string  `json:"id"`
	Category       string  `json:"category"`
	Harness        *string `json:"harness"`
	OutputFile     *string `json:"output_file"`
	Status         string  `json:"status"`
	Reason         string  `json:"reason,omitempty"`
	RulesetVersion string  `json:"ruleset_version,omitempty"`
}

type Summary struct {
	Total           int `json:"total"`
	Covered         int `json:"covered"`
	Unaudited       int `json:"unaudited"`
	CoveragePercent int `json:"coverage_percent"`
}

type Attestation struct {
	ManifestHash       string `json:"manifest_hash"`
	FindingsHash       string `json:"findings_hash"`
	CoverageLedgerHash string `json:"coverage_ledger_hash"`
	ChainOfCustodyHash string `json:"chain_of_custody_hash"`
	SignedAt           string `json:"signed_at"`
}

type CustodyEntry struct {
	Timestamp          string `json:"timestamp"`
	Actor              string `json:"actor"`
	Action             string `json:"action"`
	Harness            string `json:"harness,omitempty"`
	HarnessVersion     string `json:"harness_version,omitempty"`
	InputHash          string `json:"input_hash,omitempty"`
	OutputHash         string `json:"output_hash,omitempty"`
	FindingID          string `json:"finding_id,omitempty"`
	EvidenceHashAtTime string `json:"evidence_hash_at_time,omitempty"`
	Reason             string `json:"reason,omitempty"`
	Signature          string `json:"signature,omitempty"`
}

// ==== Context ====

type Context struct {
	PackPath    string
	PubKeyHex   string
	Manifest    *Manifest
	Findings    []Finding
	Ledger      *CoverageLedger
	Attestation *Attestation
	Custody     []CustodyEntry
}

// ==== Check 表（表驱动化）====

type Check struct {
	Name     string
	Fn       func(*Context) error
	ExitCode int
}

type CheckResult struct {
	Name     string `json:"name"`
	Passed   bool   `json:"passed"`
	Error    string `json:"error,omitempty"`
	ExitCode int    `json:"exit_code"`
	Err      error  `json:"-"`
}

var checks = []Check{
	{"Structure", checkStructure, ExitIncomplete},
	{"Signature", checkSignature, ExitBadSignature},
	{"HashChain", checkHashChain, ExitHashBroken},
	{"EvidenceRefPath", checkEvidenceRefPath, ExitIncomplete},           // E4
	{"ManifestCrossCheck", checkManifestCross, ExitIncomplete},          // E2
	{"EvidenceHashes", checkEvidenceHashes, ExitHashBroken},
	{"EvidenceDiscipline", checkEvidenceDiscipline, ExitEvidenceViolation},
	{"CoverageLedger", checkCoverageLedger, ExitCoverageGap},
	{"CoverageSummary", checkCoverageSummary, ExitCoverageGap},          // E3
	{"CustodySemantics", checkCustodySemantics, ExitEvidenceViolation},  // E1
	{"UnreferencedFiles", checkUnreferencedFiles, ExitHashBroken},
}

// ==== B2：手工扫 os.Args，flags 任意位置生效 ====

type CLIOptions struct {
	PackPath  string
	PubKeyHex string
	JSONOut   bool
}

func parseCLIArgs(args []string) (CLIOptions, error) {
	var opt CLIOptions
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			opt.JSONOut = true
		case "--public-key":
			if i+1 >= len(args) {
				return opt, fmt.Errorf("--public-key requires a value")
			}
			opt.PubKeyHex = args[i+1]
			i++
		default:
			if strings.HasPrefix(args[i], "-") {
				return opt, fmt.Errorf("unknown flag: %s", args[i])
			}
			if opt.PackPath == "" {
				opt.PackPath = args[i]
			} else {
				return opt, fmt.Errorf("unexpected positional argument: %s", args[i])
			}
		}
	}
	if opt.PackPath == "" {
		return opt, fmt.Errorf("missing pack path")
	}
	return opt, nil
}

func main() {
	opt, err := parseCLIArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "usage: verify-cli [--json] [--public-key <hex>] <pack-path>\n")
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(ExitIncomplete)
	}

	ctx := &Context{PackPath: opt.PackPath, PubKeyHex: opt.PubKeyHex}
	results := runChecks(ctx, checks)

	if opt.JSONOut {
		outputJSON(results)
	} else {
		outputText(opt.PackPath, results)
	}

	for _, r := range results {
		if !r.Passed {
			os.Exit(r.ExitCode)
		}
	}
	os.Exit(ExitPass)
}

// ==== C1：panic → recover → ExitIncomplete ====

func runChecks(ctx *Context, cs []Check) []CheckResult {
	results := make([]CheckResult, 0, len(cs))
	for _, c := range cs {
		r := safeRunCheck(c, ctx)
		results = append(results, r)
		if !r.Passed && c.Name == "Structure" {
			break
		}
	}
	return results
}

func safeRunCheck(c Check, ctx *Context) (r CheckResult) {
	defer func() {
		if rec := recover(); rec != nil {
			r = CheckResult{
				Name:     c.Name,
				Passed:   false,
				Error:    fmt.Sprintf("internal panic: %v", rec),
				ExitCode: ExitIncomplete,
				Err:      fmt.Errorf("panic: %v", rec),
			}
		}
	}()
	err := c.Fn(ctx)
	r = CheckResult{Name: c.Name, Passed: err == nil, ExitCode: c.ExitCode, Err: err}
	if err != nil {
		r.Error = err.Error()
	}
	return r
}

func outputText(packPath string, results []CheckResult) {
	fmt.Println("🔍 Evidence Pack Verification Report")
	fmt.Println("────────────────────────────────────")
	fmt.Printf("Package: %s\n", filepath.Base(packPath))
	for _, r := range results {
		if r.Passed {
			fmt.Printf("✅ %s: PASS\n", r.Name)
		} else {
			fmt.Printf("❌ %s: FAIL — %s\n", r.Name, r.Error)
		}
	}
	fmt.Println()
	allPassed := true
	for _, r := range results {
		if !r.Passed {
			allPassed = false
			break
		}
	}
	if allPassed {
		fmt.Println("Summary: ALL CHECKS PASSED")
		fmt.Println("Verdict: PACKAGE IS CRYPTOGRAPHICALLY VALID AND AUDIT-READY")
	} else {
		fmt.Println("Summary: VERIFICATION FAILED")
	}
}

func outputJSON(results []CheckResult) {
	out := struct {
		Results   []CheckResult `json:"results"`
		AllPassed bool          `json:"all_passed"`
	}{Results: results, AllPassed: true}
	for _, r := range results {
		if !r.Passed {
			out.AllPassed = false
			break
		}
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}

// ==== 工具 ====

func sha256File(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:]), nil
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

func readJSON(path string, v interface{}) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

type HashMapping struct {
	Name     string
	FullPath string
	Expected string
}

func verifyHashMappings(mappings []HashMapping) error {
	for _, m := range mappings {
		actual, err := sha256File(m.FullPath)
		if err != nil {
			return fmt.Errorf("%s: %v", m.Name, err)
		}
		if actual != m.Expected {
			return fmt.Errorf("%s hash mismatch (expected %s..., got %s...)",
				m.Name, short(m.Expected), short(actual))
		}
	}
	return nil
}

// ==== Check 1: Structure ====

func checkStructure(ctx *Context) error {
	required := []string{
		"manifest.json", "findings.json", "coverage-ledger.json",
		"chain-of-custody.jsonl", "attestation.json", "signature.bin",
	}
	for _, f := range required {
		if _, err := os.Stat(filepath.Join(ctx.PackPath, f)); err != nil {
			return fmt.Errorf("missing required file: %s", f)
		}
	}

	var manifest Manifest
	if err := readJSON(filepath.Join(ctx.PackPath, "manifest.json"), &manifest); err != nil {
		return fmt.Errorf("manifest.json: %v", err)
	}
	ctx.Manifest = &manifest

	if err := readJSON(filepath.Join(ctx.PackPath, "findings.json"), &ctx.Findings); err != nil {
		return fmt.Errorf("findings.json: %v", err)
	}

	var ledger CoverageLedger
	if err := readJSON(filepath.Join(ctx.PackPath, "coverage-ledger.json"), &ledger); err != nil {
		return fmt.Errorf("coverage-ledger.json: %v", err)
	}
	ctx.Ledger = &ledger

	var att Attestation
	if err := readJSON(filepath.Join(ctx.PackPath, "attestation.json"), &att); err != nil {
		return fmt.Errorf("attestation.json: %v", err)
	}
	ctx.Attestation = &att

	custodyData, err := os.ReadFile(filepath.Join(ctx.PackPath, "chain-of-custody.jsonl"))
	if err != nil {
		return fmt.Errorf("chain-of-custody.jsonl: %v", err)
	}
	for i, line := range strings.Split(strings.TrimSpace(string(custodyData)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var e CustodyEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return fmt.Errorf("chain-of-custody line %d: %v", i+1, err)
		}
		ctx.Custody = append(ctx.Custody, e)
	}
	return nil
}

// ==== Check 2: Signature ====

func checkSignature(ctx *Context) error {
	sigData, err := os.ReadFile(filepath.Join(ctx.PackPath, "signature.bin"))
	if err != nil {
		return fmt.Errorf("signature.bin: %v", err)
	}
	if len(sigData) != ed25519.SignatureSize {
		return fmt.Errorf("signature size %d != %d", len(sigData), ed25519.SignatureSize)
	}

	attData, err := os.ReadFile(filepath.Join(ctx.PackPath, "attestation.json"))
	if err != nil {
		return fmt.Errorf("attestation.json: %v", err)
	}

	pubKeyHex := ctx.PubKeyHex
	if pubKeyHex == "" {
		pkData, err := os.ReadFile(filepath.Join(ctx.PackPath, "public-key.hex"))
		if err != nil {
			return fmt.Errorf("no --public-key and public-key.hex missing")
		}
		pubKeyHex = strings.TrimSpace(string(pkData))
	}
	pubKey, err := hex.DecodeString(strings.TrimSpace(pubKeyHex))
	if err != nil {
		return fmt.Errorf("public key hex: %v", err)
	}
	if len(pubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("public key size %d != %d", len(pubKey), ed25519.PublicKeySize)
	}
	if !ed25519.Verify(pubKey, attData, sigData) {
		return fmt.Errorf("Ed25519 verification failed")
	}
	return nil
}

// ==== Check 3: HashChain ====

func checkHashChain(ctx *Context) error {
	att := ctx.Attestation
	return verifyHashMappings([]HashMapping{
		{"manifest", filepath.Join(ctx.PackPath, "manifest.json"), att.ManifestHash},
		{"findings", filepath.Join(ctx.PackPath, "findings.json"), att.FindingsHash},
		{"coverage-ledger", filepath.Join(ctx.PackPath, "coverage-ledger.json"), att.CoverageLedgerHash},
		{"chain-of-custody", filepath.Join(ctx.PackPath, "chain-of-custody.jsonl"), att.ChainOfCustodyHash},
	})
}

// ==== Check 4 (E4): evidence_ref 路径穿越 ====

func checkEvidenceRefPath(ctx *Context) error {
	validate := func(ref string) error {
		if filepath.IsAbs(ref) {
			return fmt.Errorf("absolute path not allowed: %s", ref)
		}
		cleaned := filepath.Clean(ref)
		if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) ||
			strings.Contains(cleaned, string(filepath.Separator)+".."+string(filepath.Separator)) ||
			strings.HasSuffix(cleaned, string(filepath.Separator)+"..") {
			return fmt.Errorf("path traversal not allowed: %s", ref)
		}
		return nil
	}
	for _, f := range ctx.Findings {
		if f.EvidenceRef == "" {
			continue
		}
		if err := validate(f.EvidenceRef); err != nil {
			return fmt.Errorf("finding %s: %v", f.ID, err)
		}
	}
	for _, s := range ctx.Ledger.Surfaces {
		if s.OutputFile != nil && *s.OutputFile != "" {
			if err := validate(*s.OutputFile); err != nil {
				return fmt.Errorf("surface %s: %v", s.ID, err)
			}
		}
	}
	return nil
}

// ==== Check 5 (E2): manifest 交叉校验 ====

func checkManifestCross(ctx *Context) error {
	for _, s := range ctx.Ledger.Surfaces {
		if s.Status != "covered" || s.Harness == nil || *s.Harness == "" {
			continue
		}
		harness := *s.Harness
		expectedVer, ok := ctx.Manifest.HarnessVersions[harness]
		if !ok {
			return fmt.Errorf("surface %s uses harness %q not in manifest.harness_versions", s.ID, harness)
		}
		if s.RulesetVersion != "" && s.RulesetVersion != expectedVer {
			return fmt.Errorf("surface %s ruleset_version=%q != manifest harness_versions[%q]=%q",
				s.ID, s.RulesetVersion, harness, expectedVer)
		}
	}
	for _, e := range ctx.Custody {
		if e.Action == "sign_attestation" && e.Actor != ctx.Manifest.Signer {
			return fmt.Errorf("sign_attestation actor=%q != manifest.signer=%q",
				e.Actor, ctx.Manifest.Signer)
		}
	}
	return nil
}

// ==== Check 6: EvidenceHashes ====

func checkEvidenceHashes(ctx *Context) error {
	evidenceDir := filepath.Clean(filepath.Join(ctx.PackPath, "evidence"))
	var mappings []HashMapping
	for _, f := range ctx.Findings {
		if f.EvidenceRef == "" || f.EvidenceHash == "" {
			continue
		}
		full := filepath.Clean(filepath.Join(evidenceDir, f.EvidenceRef))
		if !strings.HasPrefix(full, evidenceDir+string(filepath.Separator)) {
			return fmt.Errorf("finding %s evidence_ref escapes evidence dir: %s", f.ID, f.EvidenceRef)
		}
		mappings = append(mappings, HashMapping{
			Name:     fmt.Sprintf("evidence(%s)", f.EvidenceRef),
			FullPath: full,
			Expected: f.EvidenceHash,
		})
	}
	return verifyHashMappings(mappings)
}

// ==== Check 7: EvidenceDiscipline ====

func checkEvidenceDiscipline(ctx *Context) error {
	for _, f := range ctx.Findings {
		switch f.Status {
		case "confirmed":
			if f.Path == "" || f.Line == 0 {
				return fmt.Errorf("confirmed %s missing path:line", f.ID)
			}
			if f.EvidenceRef == "" || f.EvidenceHash == "" {
				return fmt.Errorf("confirmed %s missing evidence_ref/evidence_hash", f.ID)
			}
		case "needs_validation":
			if f.MissingFact == "" {
				return fmt.Errorf("needs_validation %s missing missing_fact", f.ID)
			}
		case "rejected":
			if f.RejectReason == "" {
				return fmt.Errorf("rejected %s missing reject_reason", f.ID)
			}
		default:
			return fmt.Errorf("finding %s unknown status: %q", f.ID, f.Status)
		}
	}
	return nil
}

// ==== Check 8: CoverageLedger ====

func checkCoverageLedger(ctx *Context) error {
	coveredCount, unauditedCount := 0, 0
	for _, s := range ctx.Ledger.Surfaces {
		switch s.Status {
		case "covered":
			coveredCount++
			if s.Harness == nil || *s.Harness == "" {
				return fmt.Errorf("surface %s covered but no harness", s.ID)
			}
			if s.OutputFile == nil || *s.OutputFile == "" {
				return fmt.Errorf("surface %s covered but no output_file", s.ID)
			}
			if _, err := os.Stat(filepath.Join(ctx.PackPath, "evidence", *s.OutputFile)); err != nil {
				return fmt.Errorf("surface %s output file missing: %s", s.ID, *s.OutputFile)
			}
		case "unaudited":
			unauditedCount++
			if s.Reason == "" {
				return fmt.Errorf("surface %s unaudited but no reason (silent gap)", s.ID)
			}
		}
	}
	if ctx.Ledger.Summary.Covered != coveredCount {
		return fmt.Errorf("summary.covered=%d != actual %d", ctx.Ledger.Summary.Covered, coveredCount)
	}
	if ctx.Ledger.Summary.Unaudited != unauditedCount {
		return fmt.Errorf("summary.unaudited=%d != actual %d", ctx.Ledger.Summary.Unaudited, unauditedCount)
	}
	return nil
}

// ==== Check 9 (E3): coverage_percent 自洽（四舍五入）====

func checkCoverageSummary(ctx *Context) error {
	s := ctx.Ledger.Summary
	if s.Total != len(ctx.Ledger.Surfaces) {
		return fmt.Errorf("summary.total=%d != len(surfaces)=%d", s.Total, len(ctx.Ledger.Surfaces))
	}
	if s.Total > 0 {
		expected := (s.Covered*100 + s.Total/2) / s.Total
		if s.CoveragePercent != expected {
			return fmt.Errorf("summary.coverage_percent=%d != round(covered*100/total)=%d",
				s.CoveragePercent, expected)
		}
	}
	return nil
}

// ==== Check 10 (E1): chain-of-custody 语义 ====

var allowedActions = map[string]bool{
	"run_harness":      true,
	"reject_finding":   true,
	"accept_finding":   true,
	"add_finding":      true,
	"sign_attestation": true,
}

func checkCustodySemantics(ctx *Context) error {
	findingByID := map[string]Finding{}
	for _, f := range ctx.Findings {
		findingByID[f.ID] = f
	}

	var prevTime time.Time
	for i, e := range ctx.Custody {
		if !allowedActions[e.Action] {
			return fmt.Errorf("custody line %d: unknown action %q", i+1, e.Action)
		}

		t, err := time.Parse(time.RFC3339, e.Timestamp)
		if err != nil {
			return fmt.Errorf("custody line %d: timestamp: %v", i+1, err)
		}
		if !prevTime.IsZero() && t.Before(prevTime) {
			return fmt.Errorf("custody line %d: timestamp regresses", i+1)
		}
		prevTime = t

		if e.Action == "reject_finding" || e.Action == "accept_finding" {
			if e.FindingID == "" {
				return fmt.Errorf("custody line %d: %s missing finding_id", i+1, e.Action)
			}
			f, ok := findingByID[e.FindingID]
			if !ok {
				return fmt.Errorf("custody line %d: %s unknown finding %q", i+1, e.Action, e.FindingID)
			}
			if e.EvidenceHashAtTime != "" && f.EvidenceRef != "" {
				actual, err := sha256File(filepath.Join(ctx.PackPath, "evidence", f.EvidenceRef))
				if err != nil {
					return fmt.Errorf("custody line %d: evidence hash compare: %v", i+1, err)
				}
				if actual != e.EvidenceHashAtTime {
					return fmt.Errorf("custody line %d: evidence_hash_at_time mismatch (post-hoc swap)", i+1)
				}
			}
		}
	}
	return nil
}

// ==== Check 11: UnreferencedFiles ====

func checkUnreferencedFiles(ctx *Context) error {
	referenced := map[string]bool{}
	for _, f := range ctx.Findings {
		if f.EvidenceRef != "" {
			referenced[f.EvidenceRef] = true
		}
	}
	for _, s := range ctx.Ledger.Surfaces {
		if s.OutputFile != nil && *s.OutputFile != "" {
			referenced[*s.OutputFile] = true
		}
	}
	entries, err := os.ReadDir(filepath.Join(ctx.PackPath, "evidence"))
	if err != nil {
		return fmt.Errorf("evidence dir: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if !referenced[e.Name()] {
			return fmt.Errorf("unreferenced file in evidence/: %s", e.Name())
		}
	}
	return nil
}
