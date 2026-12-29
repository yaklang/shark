package suricata

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"

	"github.com/yaklang/shark/suricata/config"
	"github.com/yaklang/shark/suricata/engine"
	"github.com/yaklang/shark/suricata/rule"
)

func buildRuleConfig(cfg Config) (*config.Config, error) {
	doc := map[string]any{}
	if err := yaml.Unmarshal([]byte(config.DefaultConfigYaml), &doc); err != nil {
		return nil, fmt.Errorf("parse default suricata config: %w", err)
	}
	vars, _ := doc["vars"].(map[string]any)
	if vars == nil {
		vars = map[string]any{}
		doc["vars"] = vars
	}
	addr, _ := vars["address-groups"].(map[string]any)
	if addr == nil {
		addr = map[string]any{}
		vars["address-groups"] = addr
	}
	port, _ := vars["port-groups"].(map[string]any)
	if port == nil {
		port = map[string]any{}
		vars["port-groups"] = port
	}
	_, explicitExternalVar := cfg.AddressVars["EXTERNAL_NET"]
	for k, v := range cfg.AddressVars {
		addr[k] = v
	}
	for k, v := range cfg.PortVars {
		port[k] = v
	}
	if cfg.HomeNet != "" {
		addr["HOME_NET"] = cfg.HomeNet
		if cfg.ExternalNet == "" && !explicitExternalVar {
			addr["EXTERNAL_NET"] = "!$HOME_NET"
		}
	}
	if cfg.ExternalNet != "" {
		addr["EXTERNAL_NET"] = cfg.ExternalNet
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode suricata config: %w", err)
	}
	return config.ParseSuricataConfig(string(out))
}

var (
	issueLineRe = regexp.MustCompile(`(?i)\bline\s*[: ]\s*(\d+)`)
	issueSIDRe  = regexp.MustCompile(`(?i)\bsid\s*:\s*(\d+)`)
	issueGIDRe  = regexp.MustCompile(`(?i)\bgid\s*:\s*(\d+)`)
)

func sourceLines(raw string) []string {
	return strings.Split(raw, "\n")
}

func lineFromIssueMessage(msg string) int {
	m := issueLineRe.FindStringSubmatch(msg)
	if len(m) != 2 {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func sidFromRaw(raw string) int {
	m := issueSIDRe.FindStringSubmatch(raw)
	if len(m) != 2 {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func gidFromRaw(raw string) int {
	m := issueGIDRe.FindStringSubmatch(raw)
	if len(m) != 2 {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func lineForRuleRaw(source, rawRule string) int {
	trimmed := strings.TrimSpace(rawRule)
	if trimmed == "" {
		return 0
	}
	idx := strings.Index(source, trimmed)
	if idx < 0 {
		return 0
	}
	return strings.Count(source[:idx], "\n") + 1
}

func parseValidationIssues(source string, diags []error) []ValidationIssue {
	if len(diags) == 0 {
		return nil
	}
	lines := sourceLines(source)
	issues := make([]ValidationIssue, 0, len(diags))
	for _, diag := range diags {
		if diag == nil {
			continue
		}
		msg := diag.Error()
		line := lineFromIssueMessage(msg)
		raw := ""
		if line > 0 && line <= len(lines) {
			raw = lines[line-1]
		}
		issue := ValidationIssue{
			Severity: "error",
			Stage:    "parse",
			Line:     line,
			Message:  msg,
			Raw:      raw,
		}
		if raw != "" {
			issue.SID = sidFromRaw(raw)
			issue.GID = gidFromRaw(raw)
		}
		issues = append(issues, issue)
	}
	return issues
}

func ruleMetaFromRule(r *rule.Rule, source string) RuleMeta {
	if r == nil {
		return RuleMeta{}
	}
	meta := RuleMeta{
		SID:       r.Sid,
		GID:       r.Gid,
		Rev:       r.Rev,
		Action:    r.Action,
		Protocol:  r.Protocol,
		Direction: r.Direction,
		Message:   r.Message,
		ClassType: r.ClassType,
		Priority:  r.Priority,
		Metadata:  append([]string(nil), r.Metadata...),
		Raw:       r.Raw,
		RuleLine:  lineForRuleRaw(source, r.Raw),
	}
	if r.SourceAddress != nil {
		meta.SourceAddr = r.SourceAddress.String()
	}
	if r.DestinationAddress != nil {
		meta.DestAddr = r.DestinationAddress.String()
	}
	if r.SourcePort != nil {
		meta.SourcePort = r.SourcePort.String()
	}
	if r.DestinationPort != nil {
		meta.DestPort = r.DestinationPort.String()
	}
	if len(r.Reference) > 0 {
		meta.References = make(map[string]string, len(r.Reference))
		for k, v := range r.Reference {
			meta.References[k] = v
		}
	}
	return meta
}

func cloneRuleMeta(meta RuleMeta) RuleMeta {
	meta.Metadata = append([]string(nil), meta.Metadata...)
	if meta.References != nil {
		refs := make(map[string]string, len(meta.References))
		for k, v := range meta.References {
			refs[k] = v
		}
		meta.References = refs
	}
	return meta
}

func prepareRules(raw string, cfg Config) ([]*rule.Rule, []RuleMeta, []ValidationIssue, error) {
	ruleCfg, err := buildRuleConfig(cfg)
	if err != nil {
		issue := ValidationIssue{Severity: "error", Stage: "compile", Keyword: "config", Message: err.Error()}
		if cfg.Strict {
			return nil, nil, []ValidationIssue{issue}, err
		}
		return nil, nil, []ValidationIssue{issue}, err
	}
	parsed, parseDiags, parseErr := rule.ParseWithConfig(raw, ruleCfg, false)
	issues := parseValidationIssues(raw, parseDiags)
	if parseErr != nil {
		msg := parseErr.Error()
		genericNoValid := strings.Contains(msg, "no valid suricata rules found")
		if !(genericNoValid && len(issues) > 0) {
			issues = append(issues, ValidationIssue{
				Severity: "error",
				Stage:    "parse",
				Line:     lineFromIssueMessage(msg),
				Keyword:  "parse",
				Message:  msg,
			})
		}
	}

	eligible := make([]*rule.Rule, 0, len(parsed))
	metas := make([]RuleMeta, 0, len(parsed))
	seen := make(map[[2]int]string, len(parsed))
	for _, r := range parsed {
		if r == nil {
			continue
		}
		ruleLine := lineForRuleRaw(raw, r.Raw)
		var ruleIssues []ValidationIssue
		seenValidation := make(map[string]struct{}, 4)
		for _, diagnostic := range rule.ValidateRule(r) {
			if diagnostic.Capability == rule.KeywordStatefulRequired {
				continue
			}
			dedupKey := diagnostic.Keyword + "\x00" + diagnostic.Reason
			if _, exists := seenValidation[dedupKey]; exists {
				continue
			}
			seenValidation[dedupKey] = struct{}{}
			ruleIssues = append(ruleIssues, ValidationIssue{
				Severity: "error",
				Stage:    "validate",
				Line:     ruleLine,
				SID:      r.Sid,
				GID:      r.Gid,
				Keyword:  diagnostic.Keyword,
				Message:  diagnostic.Reason,
				Raw:      r.Raw,
			})
		}
		if len(ruleIssues) == 0 {
			if r.Sid <= 0 {
				ruleIssues = append(ruleIssues, ValidationIssue{
					Severity: "error",
					Stage:    "compile",
					Line:     ruleLine,
					SID:      r.Sid,
					GID:      r.Gid,
					Keyword:  "sid",
					Message:  "stateful rule requires a positive sid",
					Raw:      r.Raw,
				})
			} else if firstRaw, exists := seen[[2]int{r.Gid, r.Sid}]; exists {
				if strings.TrimSpace(firstRaw) == strings.TrimSpace(r.Raw) {
					// Exact duplicate rule text (common in exported feeds) is
					// deduplicated silently.
					continue
				}
				ruleIssues = append(ruleIssues, ValidationIssue{
					Severity: "error",
					Stage:    "compile",
					Line:     ruleLine,
					SID:      r.Sid,
					GID:      r.Gid,
					Keyword:  "sid",
					Message:  fmt.Sprintf("duplicate stateful rule identity gid=%d sid=%d", r.Gid, r.Sid),
					Raw:      r.Raw,
				})
			} else if _, compileErr := engine.CompileStatefulRule(r); compileErr != nil {
				keyword := "compile"
				if strings.Contains(strings.ToLower(compileErr.Error()), "pcre") {
					keyword = "pcre"
				}
				ruleIssues = append(ruleIssues, ValidationIssue{
					Severity: "error",
					Stage:    "compile",
					Line:     ruleLine,
					SID:      r.Sid,
					GID:      r.Gid,
					Keyword:  keyword,
					Message:  compileErr.Error(),
					Raw:      r.Raw,
				})
			}
		}
		if len(ruleIssues) > 0 {
			issues = append(issues, ruleIssues...)
			continue
		}
		seen[[2]int{r.Gid, r.Sid}] = r.Raw
		eligible = append(eligible, r)
		metas = append(metas, ruleMetaFromRule(r, raw))
	}

	if cfg.Strict && len(issues) > 0 {
		return nil, nil, issues, strictIssuesError(issues)
	}
	return eligible, metas, issues, nil
}

func strictIssuesError(issues []ValidationIssue) error {
	if len(issues) == 0 {
		return nil
	}
	msgs := make([]string, 0, len(issues))
	for _, issue := range issues {
		msgs = append(msgs, issue.Message)
	}
	return fmt.Errorf("strict suricata validation failed: %s", strings.Join(msgs, "; "))
}

// ValidateRules parses and validates rules without compiling a runnable
// ruleset. It reports structured issues for parse, validation and compile
// failures. In strict mode any issue is returned as an error.
func ValidateRules(raw string, cfg Config) ([]RuleMeta, []ValidationIssue, error) {
	_, metas, issues, err := prepareRules(raw, cfg)
	return metas, issues, err
}

// CompiledRuleset owns one reference to a precompiled engine snapshot.
type CompiledRuleset struct {
	snapshot     *engine.CompiledSnapshot
	metas        []RuleMeta
	config       Config
	refs         atomic.Int64
	callerClosed atomic.Bool
}

func newCompiledRuleset(snapshot *engine.CompiledSnapshot, metas []RuleMeta, cfg Config) *CompiledRuleset {
	rs := &CompiledRuleset{snapshot: snapshot, metas: metas, config: cfg}
	rs.refs.Store(1)
	return rs
}

func (rs *CompiledRuleset) addRef() bool {
	if rs == nil {
		return false
	}
	for {
		n := rs.refs.Load()
		if n <= 0 {
			return false
		}
		if rs.refs.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (rs *CompiledRuleset) release() {
	if rs == nil {
		return
	}
	for {
		n := rs.refs.Load()
		if n <= 0 {
			return
		}
		if rs.refs.CompareAndSwap(n, n-1) {
			if n == 1 && rs.snapshot != nil {
				rs.snapshot.Release()
			}
			return
		}
	}
}

// Rules returns a defensive copy of the compiled rule summaries.
func (rs *CompiledRuleset) Rules() []RuleMeta {
	if rs == nil {
		return nil
	}
	out := make([]RuleMeta, len(rs.metas))
	for i, meta := range rs.metas {
		out[i] = cloneRuleMeta(meta)
	}
	return out
}

// Close releases the caller-owned reference. It is safe to call more than once.
func (rs *CompiledRuleset) Close() error {
	if rs == nil {
		return nil
	}
	if !rs.callerClosed.CompareAndSwap(false, true) {
		return nil
	}
	rs.release()
	return nil
}

// CompileRuleset compiles rules and all prefilter/minirehs snapshots eagerly.
func CompileRuleset(raw string, cfg Config) (*CompiledRuleset, []ValidationIssue, error) {
	eligible, metas, issues, err := prepareRules(raw, cfg)
	if err != nil {
		return nil, issues, err
	}
	snapshot, err := engine.CompileSnapshot(eligible, engine.SnapshotConfig{})
	if err != nil {
		issue := ValidationIssue{Severity: "error", Stage: "compile", Keyword: "compile", Message: err.Error()}
		issues = append(issues, issue)
		if cfg.Strict {
			return nil, issues, err
		}
		return nil, issues, err
	}
	return newCompiledRuleset(snapshot, metas, cfg), issues, nil
}

// CompileRulesetReader reads all rules from r and compiles them.
func CompileRulesetReader(r io.Reader, cfg Config) (*CompiledRuleset, []ValidationIssue, error) {
	if r == nil {
		return nil, nil, errors.New("nil ruleset reader")
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, nil, err
	}
	return CompileRuleset(string(raw), cfg)
}
