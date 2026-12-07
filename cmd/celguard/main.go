package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/nishant-devv/celguard/internal/audit"
	"github.com/nishant-devv/celguard/internal/engine"
	"github.com/nishant-devv/celguard/internal/mcp"
	"github.com/nishant-devv/celguard/internal/policy"
	"github.com/nishant-devv/celguard/internal/redact"
	"github.com/nishant-devv/celguard/internal/tester"
)

var version = "v0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "wrap":
		err = runWrap(os.Args[2:])
	case "proxy":
		err = runProxy(os.Args[2:])
	case "hook":
		err = runHook(os.Args[2:])
	case "init":
		err = runInit(os.Args[2:])
	case "test":
		err = runTest(os.Args[2:])
	case "audit":
		err = runAudit(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("celguard %s\n", version)
		return
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "celguard: unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "celguard error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `celguard %s — Microsecond CEL policy firewall & secret redactor for MCP servers

Usage:
  celguard wrap   [flags] -- <mcp-server-cmd> [args...]   Wrap any stdio MCP server
  celguard proxy  [flags] --target <url>                  Reverse-proxy an HTTP/SSE MCP server
  celguard hook   claude [flags]                          Evaluate Claude Code PreToolUse JSON on stdin
  celguard init   [--preset default|k8s|github|postgres|filesystem] [--out celguard.yaml]
  celguard test   <test-file.yaml> [more...]              Run offline declarative policy unit tests
  celguard audit  <audit.jsonl>                           Summarize decisions & p50/p99 latency
  celguard version                                        Print version

Examples:
  celguard wrap -- npx -y @modelcontextprotocol/server-filesystem .
  celguard wrap --preset k8s -- npx -y kubernetes-mcp-server
  celguard proxy --listen :8090 --target http://localhost:8080 --policy celguard.yaml
  celguard test policies/kubernetes-mcp.test.yaml
`, version)
}

func loadPolicy(policyPath, preset string) (*policy.PolicyFile, error) {
	if policyPath != "" {
		return policy.LoadFile(policyPath)
	}
	if preset == "" {
		preset = "default"
	}
	return policy.LoadPreset(preset)
}

func runWrap(args []string) error {
	// Split at "--" so downstream flags aren't parsed by celguard.
	var flagArgs, cmdArgs []string
	for i, a := range args {
		if a == "--" {
			flagArgs = args[:i]
			cmdArgs = args[i+1:]
			break
		}
	}
	if len(cmdArgs) == 0 {
		flagArgs = args
	}

	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	policyPath := fs.String("policy", "", "Path to celguard YAML policy file")
	preset := fs.String("preset", "default", "Built-in preset ("+strings.Join(policy.PresetNames(), "|")+")")
	auditLog := fs.String("audit-log", "", "Path to JSONL audit log file")
	dryRun := fs.Bool("dry-run", false, "Log policy denials without blocking tool calls")
	watch := fs.Bool("watch", false, "Hot-reload --policy file on change without restarting MCP server")
	quiet := fs.Bool("quiet", false, "Suppress stderr status lines")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(cmdArgs) == 0 {
		cmdArgs = fs.Args()
	}
	if len(cmdArgs) == 0 {
		return fmt.Errorf("usage: celguard wrap [flags] -- <mcp-server-cmd> [args...]")
	}

	pf, err := loadPolicy(*policyPath, *preset)
	if err != nil {
		return err
	}
	eng, err := engine.New(pf)
	if err != nil {
		return err
	}
	red, err := redact.New(pf.Spec.Redact.Enabled, pf.Spec.Redact.Placeholder, pf.Spec.Redact.CustomRegexes)
	if err != nil {
		return err
	}
	aud, err := audit.New(*auditLog, os.Stderr, *quiet)
	if err != nil {
		return err
	}
	defer aud.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *watch && *policyPath != "" {
		stopCh := make(chan struct{})
		defer close(stopCh)
		go policy.WatchFile(*policyPath, time.Second, func(updated *policy.PolicyFile) {
			if err := eng.Reload(updated); err != nil {
				fmt.Fprintf(os.Stderr, "celguard [RELOAD-ERR] %v\n", err)
				return
			}
			if !*quiet {
				fmt.Fprintf(os.Stderr, "celguard [RELOAD] loaded %d rules from %s\n", len(updated.Spec.Rules), *policyPath)
			}
		}, func(err error) {
			fmt.Fprintf(os.Stderr, "celguard [RELOAD-ERR] %v\n", err)
		}, stopCh)
	}

	proxy := &mcp.StdioProxy{
		Engine:   eng,
		Redactor: red,
		Audit:    aud,
		DryRun:   *dryRun,
	}
	return proxy.RunCommand(ctx, cmdArgs, os.Stdin, os.Stdout, os.Stderr)
}

func runProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	listen := fs.String("listen", ":8090", "Address to listen on")
	target := fs.String("target", "", "Upstream HTTP/SSE MCP server URL (required)")
	policyPath := fs.String("policy", "", "Path to celguard YAML policy file")
	preset := fs.String("preset", "default", "Built-in preset")
	auditLog := fs.String("audit-log", "", "Path to JSONL audit log file")
	dryRun := fs.Bool("dry-run", false, "Log policy denials without blocking")
	watch := fs.Bool("watch", false, "Hot-reload --policy file on change without restarting proxy")
	quiet := fs.Bool("quiet", false, "Suppress stderr status lines")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" {
		return fmt.Errorf("--target URL is required")
	}

	pf, err := loadPolicy(*policyPath, *preset)
	if err != nil {
		return err
	}
	eng, err := engine.New(pf)
	if err != nil {
		return err
	}
	red, err := redact.New(pf.Spec.Redact.Enabled, pf.Spec.Redact.Placeholder, pf.Spec.Redact.CustomRegexes)
	if err != nil {
		return err
	}
	aud, err := audit.New(*auditLog, os.Stderr, *quiet)
	if err != nil {
		return err
	}
	defer aud.Close()

	hp, err := mcp.NewHTTPProxy(*target, eng, red, aud, *dryRun)
	if err != nil {
		return err
	}
	if *watch && *policyPath != "" {
		stopCh := make(chan struct{})
		defer close(stopCh)
		go policy.WatchFile(*policyPath, time.Second, func(updated *policy.PolicyFile) {
			if err := eng.Reload(updated); err != nil {
				fmt.Fprintf(os.Stderr, "celguard [RELOAD-ERR] %v\n", err)
				return
			}
			if !*quiet {
				fmt.Fprintf(os.Stderr, "celguard [RELOAD] loaded %d rules from %s\n", len(updated.Spec.Rules), *policyPath)
			}
		}, func(err error) {
			fmt.Fprintf(os.Stderr, "celguard [RELOAD-ERR] %v\n", err)
		}, stopCh)
	}
	fmt.Fprintf(os.Stderr, "celguard proxy listening on %s -> %s (%d CEL rules)\n", *listen, *target, len(pf.Spec.Rules))
	srv := &http.Server{
		Addr:              *listen,
		Handler:           hp.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv.ListenAndServe()
}

func runHook(args []string) error {
	if len(args) == 0 || args[0] != "claude" {
		return fmt.Errorf("usage: celguard hook claude [--policy file.yaml] [--preset default]")
	}
	fs := flag.NewFlagSet("hook claude", flag.ContinueOnError)
	policyPath := fs.String("policy", "", "Path to celguard YAML policy file")
	preset := fs.String("preset", "default", "Built-in preset")
	auditLog := fs.String("audit-log", "", "Path to JSONL audit log file")
	dryRun := fs.Bool("dry-run", false, "Log policy denials without blocking")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	pf, err := loadPolicy(*policyPath, *preset)
	if err != nil {
		return err
	}
	eng, err := engine.New(pf)
	if err != nil {
		return err
	}
	aud, err := audit.New(*auditLog, os.Stderr, true)
	if err != nil {
		return err
	}
	defer aud.Close()

	code, feedback, err := mcp.EvaluateClaudeHook(os.Stdin, eng, aud, *dryRun)
	if err != nil {
		return err
	}
	if feedback != "" {
		fmt.Fprintln(os.Stderr, feedback)
	}
	if code != 0 {
		os.Exit(code)
	}
	return nil
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	preset := fs.String("preset", "default", "Preset name ("+strings.Join(policy.PresetNames(), "|")+")")
	out := fs.String("out", "celguard.yaml", "Output policy file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	y, err := policy.PresetYAML(*preset)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, []byte(y), 0o644); err != nil {
		return err
	}
	fmt.Printf("Created %s using preset %q\n", *out, *preset)
	return nil
}

func runTest(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: celguard test <test-file.yaml> [more...]")
	}
	passed, failed := 0, 0
	for _, path := range args {
		results, err := tester.RunFile(path)
		if err != nil {
			return err
		}
		fmt.Printf("=== %s ===\n", path)
		for _, r := range results {
			if r.Passed {
				passed++
				fmt.Printf("  PASS  %s\n", r.Name)
			} else {
				failed++
				fmt.Printf("  FAIL  %s: %s\n", r.Name, r.Detail)
			}
		}
	}
	fmt.Printf("\nTotal: %d passed, %d failed\n", passed, failed)
	if failed > 0 {
		os.Exit(1)
	}
	return nil
}

func runAudit(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: celguard audit <audit.jsonl>")
	}
	s, err := audit.SummarizeFile(args[0])
	if err != nil {
		return err
	}
	fmt.Printf("Audit Summary (%s)\n", args[0])
	fmt.Printf("  Total events : %d\n", s.Total)
	fmt.Printf("  Allowed      : %d\n", s.Allowed)
	fmt.Printf("  Denied       : %d\n", s.Denied)
	fmt.Printf("  Warned       : %d\n", s.Warned)
	fmt.Printf("  Redacted     : %d\n", s.Redacted)
	fmt.Printf("  Latency p50  : %dµs\n", s.P50Micros)
	fmt.Printf("  Latency p99  : %dµs\n", s.P99Micros)
	if len(s.TopRules) > 0 {
		fmt.Println("  Triggered rules:")
		keys := make([]string, 0, len(s.TopRules))
		for k := range s.TopRules {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("    - %s: %d\n", k, s.TopRules[k])
		}
	}
	return nil
}
