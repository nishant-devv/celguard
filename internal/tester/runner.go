package tester

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nishant-devv/celguard/internal/engine"
	"github.com/nishant-devv/celguard/internal/policy"
	"github.com/nishant-devv/celguard/internal/redact"
	"gopkg.in/yaml.v3"
)

// TestSuite is a declarative YAML test file for `celguard test`.
type TestSuite struct {
	Policy string     `yaml:"policy"` // path to policy YAML (relative to test file) or "preset:<name>"
	Tests  []TestCase `yaml:"tests"`
}

// TestCase defines a single tool-call or response-redaction assertion.
type TestCase struct {
	Name          string         `yaml:"name"`
	Server        string         `yaml:"server,omitempty"`
	Tool          string         `yaml:"tool"`
	Args          map[string]any `yaml:"args,omitempty"`
	ExpectAction  policy.Action  `yaml:"expectAction,omitempty"` // allow, deny, warn, audit
	ExpectRule    string         `yaml:"expectRule,omitempty"`
	ResponseText  string         `yaml:"responseText,omitempty"`
	ExpectRedacts []string       `yaml:"expectRedacts,omitempty"`
}

// CaseResult holds the outcome of running a single TestCase.
type CaseResult struct {
	Name   string
	Passed bool
	Detail string
}

// RunFile executes all TestCases defined in testPath.
func RunFile(testPath string) ([]CaseResult, error) {
	raw, err := os.ReadFile(testPath)
	if err != nil {
		return nil, fmt.Errorf("reading test file %q: %w", testPath, err)
	}
	var suite TestSuite
	if err := yaml.Unmarshal(raw, &suite); err != nil {
		return nil, fmt.Errorf("parsing test YAML %q: %w", testPath, err)
	}

	var pf *policy.PolicyFile
	if strings.HasPrefix(suite.Policy, "preset:") {
		pf, err = policy.LoadPreset(strings.TrimPrefix(suite.Policy, "preset:"))
	} else {
		pPath := suite.Policy
		if !filepath.IsAbs(pPath) {
			pPath = filepath.Join(filepath.Dir(testPath), pPath)
		}
		pf, err = policy.LoadFile(pPath)
	}
	if err != nil {
		return nil, fmt.Errorf("loading policy %q: %w", suite.Policy, err)
	}

	eng, err := engine.New(pf)
	if err != nil {
		return nil, err
	}
	red, err := redact.New(pf.Spec.Redact.Enabled, pf.Spec.Redact.Placeholder, pf.Spec.Redact.CustomRegexes)
	if err != nil {
		return nil, err
	}

	results := make([]CaseResult, 0, len(suite.Tests))
	for _, tc := range suite.Tests {
		res := CaseResult{Name: tc.Name, Passed: true}

		if tc.ExpectAction != "" || tc.Tool != "" {
			dec := eng.Evaluate(engine.EvalInput{
				Server: tc.Server,
				Method: "tools/call",
				Tool:   tc.Tool,
				Args:   tc.Args,
			})
			if tc.ExpectAction != "" && dec.Action != tc.ExpectAction {
				res.Passed = false
				res.Detail = fmt.Sprintf("expected action %q, got %q (rule=%q)", tc.ExpectAction, dec.Action, dec.RuleName)
			}
			if res.Passed && tc.ExpectRule != "" && dec.RuleName != tc.ExpectRule {
				res.Passed = false
				res.Detail = fmt.Sprintf("expected rule %q, got %q", tc.ExpectRule, dec.RuleName)
			}
		}

		if res.Passed && tc.ResponseText != "" {
			_, hits := red.Redact(tc.ResponseText)
			hitSet := make(map[string]struct{}, len(hits))
			for _, h := range hits {
				hitSet[h] = struct{}{}
			}
			for _, want := range tc.ExpectRedacts {
				if _, ok := hitSet[want]; !ok {
					res.Passed = false
					res.Detail = fmt.Sprintf("expected redaction %q, got %v", want, hits)
					break
				}
			}
		}

		results = append(results, res)
	}
	return results, nil
}
