package engine

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/nishant-devv/celguard/internal/policy"
)

// EvalInput represents an intercepted MCP tool call passed to CEL rules.
type EvalInput struct {
	Server string         // Optional MCP server name/command
	Method string         // JSON-RPC method, e.g. "tools/call"
	Tool   string         // MCP tool name, e.g. "k8s_delete_pod"
	Args   map[string]any // Tool arguments map
}

// Decision is the result of evaluating an EvalInput against compiled CEL rules.
type Decision struct {
	Action   policy.Action
	RuleName string
	Message  string
	Duration time.Duration
	Matched  bool
}

type compiledRule struct {
	rule  policy.Rule
	match cel.Program
	deny  cel.Program
}

type compiledPolicy struct {
	file  *policy.PolicyFile
	rules []compiledRule
}

// Engine evaluates MCP tool calls against pre-compiled CEL programs.
// It is safe for concurrent use and supports lock-free hot-reloading.
type Engine struct {
	current atomic.Pointer[compiledPolicy]
	env     *cel.Env
	pool    sync.Pool
}

var (
	secretPathPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(^|[\\/])\.env(\..+)?$`),
		regexp.MustCompile(`(?i)(^|[\\/])(\.ssh[\\/]|id_rsa|id_ed25519|id_ecdsa|authorized_keys)`),
		regexp.MustCompile(`(?i)(^|[\\/])(\.aws[\\/]credentials|\.kube[\\/]config|\.npmrc|\.pypirc|\.netrc|\.docker[\\/]config\.json)$`),
		regexp.MustCompile(`(?i)\.(pem|key|p12|pfx|jks|keystore)$`),
		regexp.MustCompile(`(?i)(^|[\\/])(secrets?|credentials?)\.(json|ya?ml|toml|txt)$`),
	}

	destructiveSQLPattern = regexp.MustCompile(`(?i)\b(DROP|TRUNCATE|ALTER|GRANT|REVOKE|INSERT|UPDATE|REPLACE|MERGE|CREATE)\b|\bDELETE\s+FROM\b`)
)

func newCELEnv() (*cel.Env, error) {
	return cel.NewEnv(
		cel.Variable("server", cel.StringType),
		cel.Variable("method", cel.StringType),
		cel.Variable("tool", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("args", cel.MapType(cel.StringType, cel.DynType)),
		cel.Function("isSecretPath",
			cel.Overload("isSecretPath_string",
				[]*cel.Type{cel.StringType}, cel.BoolType,
				cel.UnaryBinding(func(val ref.Val) ref.Val {
					s, ok := val.Value().(string)
					if !ok {
						return types.Bool(false)
					}
					return types.Bool(IsSecretPath(s))
				}),
			),
		),
		cel.Function("isDestructiveSQL",
			cel.Overload("isDestructiveSQL_string",
				[]*cel.Type{cel.StringType}, cel.BoolType,
				cel.UnaryBinding(func(val ref.Val) ref.Val {
					s, ok := val.Value().(string)
					if !ok {
						return types.Bool(false)
					}
					return types.Bool(IsDestructiveSQL(s))
				}),
			),
		),
		cel.Function("matchesGlob",
			cel.Overload("matchesGlob_string_string",
				[]*cel.Type{cel.StringType, cel.StringType}, cel.BoolType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					s, ok1 := lhs.Value().(string)
					pat, ok2 := rhs.Value().(string)
					if !ok1 || !ok2 {
						return types.Bool(false)
					}
					matched, err := filepath.Match(pat, s)
					if err != nil {
						return types.Bool(false)
					}
					return types.Bool(matched)
				}),
			),
		),
	)
}

// IsSecretPath returns true if p looks like a sensitive credential, key, or .env path.
func IsSecretPath(p string) bool {
	cleaned := strings.TrimSpace(p)
	if cleaned == "" {
		return false
	}
	for _, re := range secretPathPatterns {
		if re.MatchString(cleaned) {
			return true
		}
	}
	return false
}

// IsDestructiveSQL returns true if q contains DDL or mutating SQL statements.
func IsDestructiveSQL(q string) bool {
	return destructiveSQLPattern.MatchString(q)
}

// New compiles a PolicyFile into an Engine ready for microsecond evaluations.
func New(pf *policy.PolicyFile) (*Engine, error) {
	env, err := newCELEnv()
	if err != nil {
		return nil, fmt.Errorf("creating CEL environment: %w", err)
	}
	e := &Engine{
		env: env,
		pool: sync.Pool{
			New: func() any {
				return map[string]any{
					"server": "",
					"method": "",
					"tool":   map[string]any{"name": ""},
					"args":   map[string]any{},
				}
			},
		},
	}
	if err := e.Reload(pf); err != nil {
		return nil, err
	}
	return e, nil
}

// Reload compiles a new PolicyFile and atomically swaps it into the Engine.
func (e *Engine) Reload(pf *policy.PolicyFile) error {
	if err := pf.Validate(); err != nil {
		return err
	}
	compiled := make([]compiledRule, 0, len(pf.Spec.Rules))
	for _, r := range pf.Spec.Rules {
		cr := compiledRule{rule: r}
		if r.Match != "" {
			prg, err := e.compileBool(r.Name, "match", r.Match)
			if err != nil {
				return err
			}
			cr.match = prg
		}
		if r.Deny != "" {
			prg, err := e.compileBool(r.Name, "deny", r.Deny)
			if err != nil {
				return err
			}
			cr.deny = prg
		}
		compiled = append(compiled, cr)
	}
	e.current.Store(&compiledPolicy{
		file:  pf,
		rules: compiled,
	})
	return nil
}

func (e *Engine) compileBool(ruleName, field, expr string) (cel.Program, error) {
	ast, iss := e.env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, fmt.Errorf("rule %q (%s): CEL compile error: %w", ruleName, field, iss.Err())
	}
	if ast.OutputType() != cel.BoolType && ast.OutputType() != cel.DynType {
		return nil, fmt.Errorf("rule %q (%s): expression must return bool, got %s", ruleName, field, ast.OutputType())
	}
	prg, err := e.env.Program(ast)
	if err != nil {
		return nil, fmt.Errorf("rule %q (%s): CEL program error: %w", ruleName, field, err)
	}
	return prg, nil
}

// Policy returns the currently active PolicyFile.
func (e *Engine) Policy() *policy.PolicyFile {
	return e.current.Load().file
}

// Evaluate runs all compiled CEL rules against input using pooled activation maps.
// First matching rule wins; otherwise DefaultAction applies.
func (e *Engine) Evaluate(in EvalInput) Decision {
	start := time.Now()
	cp := e.current.Load()

	vars := e.pool.Get().(map[string]any)
	vars["server"] = in.Server
	vars["method"] = in.Method
	toolMap := vars["tool"].(map[string]any)
	toolMap["name"] = in.Tool
	if in.Args != nil {
		vars["args"] = in.Args
	} else {
		vars["args"] = map[string]any{}
	}
	defer func() {
		vars["args"] = nil
		e.pool.Put(vars)
	}()

	for _, cr := range cp.rules {
		if cr.match != nil {
			matched, err := evalBool(cr.match, vars)
			if err != nil || !matched {
				continue
			}
		}
		if cr.deny != nil {
			triggered, err := evalBool(cr.deny, vars)
			if err != nil || !triggered {
				continue
			}
		}
		msg := cr.rule.Message
		if msg == "" {
			msg = fmt.Sprintf("Blocked by celguard rule %q", cr.rule.Name)
		}
		return Decision{
			Action:   cr.rule.Action,
			RuleName: cr.rule.Name,
			Message:  msg,
			Duration: time.Since(start),
			Matched:  true,
		}
	}

	return Decision{
		Action:   cp.file.Spec.DefaultAction,
		Duration: time.Since(start),
		Matched:  false,
	}
}

func evalBool(prg cel.Program, vars map[string]any) (bool, error) {
	out, _, err := prg.Eval(vars)
	if err != nil {
		return false, err
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("non-bool result %T", out.Value())
	}
	return b, nil
}
