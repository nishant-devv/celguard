package policy

import (
	"fmt"
	"sort"
)

var presets = map[string]string{
	"default": `apiVersion: celguard.io/v1alpha1
kind: MCPPolicy
metadata:
  name: default-safe
  description: Zero-config baseline guardrails for local AI coding agents and MCP servers
spec:
  defaultAction: allow
  redact:
    enabled: true
    placeholder: "[REDACTED]"
  rules:
    - name: block-secret-files
      match: 'has(args.path) || has(args.file_path) || has(args.filename)'
      deny: 'isSecretPath(has(args.path) ? string(args.path) : (has(args.file_path) ? string(args.file_path) : string(args.filename)))'
      action: deny
      message: "Reading or modifying sensitive credential/env files is blocked by policy"

    - name: block-destructive-shell
      match: 'has(args.command) || has(args.cmd)'
      deny: '(has(args.command) ? string(args.command) : string(args.cmd)).matches("(?i)(rm\\s+-[a-z]*r[a-z]*f|mkfs\\.|dd\\s+if=|:\\(\\)\\{\\s*:\\|:\\&\\s*\\};:|curl[^|]+\\|\\s*(ba)?sh|wget[^|]+\\|\\s*(ba)?sh)")'
      action: deny
      message: "Destructive or remote-pipe shell commands are blocked by policy"

    - name: block-k8s-prod-mutations
      match: 'tool.name.matches("(?i)(k8s|kube|pod|deploy|namespace).*")'
      deny: '(has(args.namespace) && string(args.namespace).matches("(?i)^(prod|production|kube-system)$")) && tool.name.matches("(?i).*(delete|exec|patch|apply|scale|drain).*")'
      action: deny
      message: "Destructive Kubernetes operations in production/kube-system namespaces are blocked"

    - name: block-destructive-sql
      match: 'has(args.query) || has(args.sql)'
      deny: 'isDestructiveSQL(has(args.query) ? string(args.query) : string(args.sql))'
      action: deny
      message: "Destructive SQL statements (DROP/TRUNCATE/ALTER/DELETE without WHERE) are blocked"
`,

	"k8s": `apiVersion: celguard.io/v1alpha1
kind: MCPPolicy
metadata:
  name: kubernetes-mcp-safe
  description: Production guardrails for containers/kubernetes-mcp-server and K8s MCP tools
spec:
  defaultAction: allow
  redact:
    enabled: true
    placeholder: "[REDACTED]"
  rules:
    - name: block-prod-delete-and-exec
      match: 'has(args.namespace) && string(args.namespace).matches("(?i)^(prod|production|kube-system|kube-public)$")'
      deny: 'tool.name.matches("(?i).*(delete|exec|run|patch|apply|scale|cordon|drain).*")'
      action: deny
      message: "Mutating or destructive Kubernetes operations in protected namespaces are blocked"

    - name: block-secret-reads
      match: 'has(args.kind) || has(args.resource)'
      deny: '(has(args.kind) ? string(args.kind) : string(args.resource)).matches("(?i)^secrets?$")'
      action: deny
      message: "Direct access to Kubernetes Secret objects via MCP is blocked"

    - name: warn-cluster-wide-list
      match: 'tool.name.matches("(?i).*(list|get).*")'
      deny: '!has(args.namespace) || string(args.namespace) == ""'
      action: warn
      message: "Cluster-wide resource listing without a namespace filter"
`,

	"github": `apiVersion: celguard.io/v1alpha1
kind: MCPPolicy
metadata:
  name: github-mcp-safe
  description: Guardrails for GitHub MCP servers (protect main branches, force-pushes, repo deletion)
spec:
  defaultAction: allow
  redact:
    enabled: true
    placeholder: "[REDACTED]"
  rules:
    - name: block-repo-delete-or-transfer
      deny: 'tool.name.matches("(?i).*(delete_repo|transfer_repo|delete_branch).*")'
      action: deny
      message: "Repository and branch deletion via MCP is blocked"

    - name: block-direct-push-to-main
      match: 'tool.name.matches("(?i).*(push|create_or_update_file|merge).*") && has(args.branch)'
      deny: 'string(args.branch) in ["main", "master", "production"]'
      action: deny
      message: "Direct writes or merges to protected branches (main/master/production) are blocked"
`,

	"postgres": `apiVersion: celguard.io/v1alpha1
kind: MCPPolicy
metadata:
  name: postgres-readonly
  description: Enforce read-only SQL queries and redact sensitive columns in Postgres MCP servers
spec:
  defaultAction: allow
  redact:
    enabled: true
    placeholder: "[REDACTED]"
  rules:
    - name: enforce-readonly-sql
      match: 'has(args.sql) || has(args.query)'
      deny: 'isDestructiveSQL(has(args.sql) ? string(args.sql) : string(args.query))'
      action: deny
      message: "Write or DDL SQL statements are blocked by read-only policy"

    - name: block-pg-catalog-secrets
      match: 'has(args.sql) || has(args.query)'
      deny: '(has(args.sql) ? string(args.sql) : string(args.query)).matches("(?i)pg_shadow|pg_authid")'
      action: deny
      message: "Querying PostgreSQL credential catalog tables is blocked"
`,

	"filesystem": `apiVersion: celguard.io/v1alpha1
kind: MCPPolicy
metadata:
  name: filesystem-safe
  description: Prevent secret file exfiltration, path traversal, and node_modules bloat
spec:
  defaultAction: allow
  redact:
    enabled: true
    placeholder: "[REDACTED]"
  rules:
    - name: block-secret-files
      match: 'has(args.path)'
      deny: 'isSecretPath(string(args.path))'
      action: deny
      message: "Access to .env, SSH keys, kubeconfig, or credential files is blocked"

    - name: block-path-traversal
      match: 'has(args.path)'
      deny: 'string(args.path).contains("..")'
      action: deny
      message: "Path traversal ('..') is blocked by policy"

    - name: block-node-modules-and-git
      match: 'has(args.path)'
      deny: 'string(args.path).matches("(?i)(^|[\\\\/])(node_modules|\\.git)([\\\\/]|$)")'
      action: deny
      message: "Reading node_modules or .git directories via MCP is blocked to prevent token bloat"
`,
}

// PresetYAML returns the raw YAML for a named built-in preset.
func PresetYAML(name string) (string, error) {
	if name == "" {
		name = "default"
	}
	y, ok := presets[name]
	if !ok {
		return "", fmt.Errorf("unknown preset %q (available: %v)", name, PresetNames())
	}
	return y, nil
}

// LoadPreset parses and validates a built-in preset policy.
func LoadPreset(name string) (*PolicyFile, error) {
	y, err := PresetYAML(name)
	if err != nil {
		return nil, err
	}
	return Parse([]byte(y))
}

// PresetNames returns all available preset names in sorted order.
func PresetNames() []string {
	names := make([]string, 0, len(presets))
	for k := range presets {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
