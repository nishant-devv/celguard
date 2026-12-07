package redact

import (
	"fmt"
	"regexp"
)

type pattern struct {
	name string
	re   *regexp.Regexp
}

var builtinPatterns = []pattern{
	{name: "aws-access-key", re: regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{name: "github-token", re: regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`)},
	{name: "github-fine-grained", re: regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{30,}\b`)},
	{name: "anthropic-key", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`)},
	{name: "openai-key", re: regexp.MustCompile(`\bsk-(proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b`)},
	{name: "slack-token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{name: "private-key-pem", re: regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)},
	{name: "jwt-token", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{name: "env-secret-assignment", re: regexp.MustCompile(`(?im)^([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|TOKEN|PRIVATE_KEY|DATABASE_URL)[A-Z0-9_]*\s*=\s*)(.+)$`)},
}

// Redactor scans tool output strings and replaces detected secrets with a placeholder.
type Redactor struct {
	enabled     bool
	placeholder string
	patterns    []pattern
}

// New constructs a Redactor with built-in secret detectors and optional custom regexes.
func New(enabled bool, placeholder string, customRegexes []string) (*Redactor, error) {
	if placeholder == "" {
		placeholder = "[REDACTED]"
	}
	pats := make([]pattern, 0, len(builtinPatterns)+len(customRegexes))
	pats = append(pats, builtinPatterns...)
	for i, raw := range customRegexes {
		re, err := regexp.Compile(raw)
		if err != nil {
			return nil, fmt.Errorf("compiling custom redact regex[%d] %q: %w", i, raw, err)
		}
		pats = append(pats, pattern{name: fmt.Sprintf("custom-%d", i), re: re})
	}
	return &Redactor{
		enabled:     enabled,
		placeholder: placeholder,
		patterns:    pats,
	}, nil
}

// Redact replaces all detected secrets in text, returning the sanitized string and matched rule names.
func (r *Redactor) Redact(text string) (string, []string) {
	if !r.enabled || text == "" {
		return text, nil
	}
	var hits []string
	out := text
	for _, p := range r.patterns {
		if !p.re.MatchString(out) {
			continue
		}
		hits = append(hits, p.name)
		if p.name == "env-secret-assignment" {
			out = p.re.ReplaceAllString(out, "${1}"+r.placeholder)
		} else {
			out = p.re.ReplaceAllString(out, r.placeholder)
		}
	}
	return out, hits
}
