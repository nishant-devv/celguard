package policy

import "fmt"

// Action defines what celguard does when a rule matches.
type Action string

const (
	ActionDeny  Action = "deny"
	ActionWarn  Action = "warn"
	ActionAudit Action = "audit"
	ActionAllow Action = "allow"
)

// PolicyFile is the top-level YAML configuration for celguard.
type PolicyFile struct {
	APIVersion string       `yaml:"apiVersion"`
	Kind       string       `yaml:"kind"`
	Metadata   Metadata     `yaml:"metadata"`
	Spec       PolicySpec   `yaml:"spec"`
}

// Metadata identifies a policy file.
type Metadata struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description,omitempty"`
}

// PolicySpec holds enforcement defaults, secret redaction settings, and rules.
type PolicySpec struct {
	DefaultAction Action       `yaml:"defaultAction,omitempty"` // default: allow
	Redact        RedactConfig `yaml:"redact,omitempty"`
	Rules         []Rule       `yaml:"rules"`
}

// RedactConfig controls outbound secret redaction on MCP tool responses.
type RedactConfig struct {
	Enabled       bool     `yaml:"enabled"`
	CustomRegexes []string `yaml:"customRegexes,omitempty"`
	Placeholder   string   `yaml:"placeholder,omitempty"` // default: [REDACTED]
}

// Rule defines a single CEL policy rule evaluated against MCP tool calls.
type Rule struct {
	Name    string `yaml:"name"`
	Match   string `yaml:"match,omitempty"` // optional CEL predicate; empty means match all tool calls
	Deny    string `yaml:"deny,omitempty"`  // CEL predicate: if true, triggers action (default: deny)
	Action  Action `yaml:"action,omitempty"`
	Message string `yaml:"message,omitempty"`
}

// Validate checks structural validity of a PolicyFile before CEL compilation.
func (p *PolicyFile) Validate() error {
	if p.Spec.DefaultAction == "" {
		p.Spec.DefaultAction = ActionAllow
	}
	switch p.Spec.DefaultAction {
	case ActionAllow, ActionDeny, ActionWarn, ActionAudit:
	default:
		return fmt.Errorf("invalid defaultAction %q", p.Spec.DefaultAction)
	}
	if p.Spec.Redact.Placeholder == "" {
		p.Spec.Redact.Placeholder = "[REDACTED]"
	}
	seen := make(map[string]struct{}, len(p.Spec.Rules))
	for i := range p.Spec.Rules {
		r := &p.Spec.Rules[i]
		if r.Name == "" {
			return fmt.Errorf("rule[%d]: name is required", i)
		}
		if _, dup := seen[r.Name]; dup {
			return fmt.Errorf("rule[%d]: duplicate rule name %q", i, r.Name)
		}
		seen[r.Name] = struct{}{}
		if r.Match == "" && r.Deny == "" {
			return fmt.Errorf("rule %q: at least one of 'match' or 'deny' CEL expression is required", r.Name)
		}
		if r.Action == "" {
			r.Action = ActionDeny
		}
		switch r.Action {
		case ActionAllow, ActionDeny, ActionWarn, ActionAudit:
		default:
			return fmt.Errorf("rule %q: invalid action %q", r.Name, r.Action)
		}
	}
	return nil
}
