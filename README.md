# celguard

[![CI](https://github.com/nishant-devv/celguard/actions/workflows/ci.yml/badge.svg)](https://github.com/nishant-devv/celguard/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.23+-00ADD8?logo=go)](go.mod)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**Microsecond CEL policy firewall & secret redactor for MCP servers and AI coding agents.**

`celguard` wraps any **Model Context Protocol (MCP)** server (`stdio` or Streamable HTTP/SSE) or Claude Code `PreToolUse` hook in a single Go binary. It evaluates pre-compiled **Common Expression Language (CEL)** policies on every tool call—blocking destructive operations before they hit your cluster/database/filesystem—and redacts leaked secrets from tool outputs before the LLM ever sees them.

Zero LLM calls. Zero sidecars. Zero Rego. **~58–79 µs** per tool call.

![celguard demo](assets/demo.gif)

---

## Why celguard?

MCP standardized how AI agents call tools, but left **tool-call authorization** out of the protocol. Prompt-level guardrails (*"please don't delete prod"*) fail under prompt injection and model drift.

Built out of production experience optimizing Kubernetes & [Kyverno](https://github.com/kyverno/kyverno) CEL policy engines, `celguard` brings the exact same deterministic, pre-compiled `cel-go` model to AI agent tool boundaries:

```text
AI Agent (Claude Code / Cursor / Any MCP Client)
       │
       ▼  JSON-RPC 2.0 (stdio or HTTP/SSE)
┌──────────────────────────────────────────────────────┐
│  celguard (single Go binary, ~58–79 µs overhead)     │
│   ├─ Inbound:  pre-compiled cel-go rules (deny/warn) │
│   └─ Outbound: secret redactor (AWS/GH/JWT/PEM/.env) │
└──────────────────────────────────────────────────────┘
       │
       ▼
MCP Server (kubernetes-mcp, postgres, github, filesystem)
```

When a call is denied, `celguard` returns a structured JSON-RPC error (`-32043`) explaining *which* rule blocked it so the agent safely self-corrects instead of crashing.

---

## Quickstart (30 seconds)

### Install

```bash
go install github.com/nishant-devv/celguard/cmd/celguard@latest
```

### 1. Wrap any `stdio` MCP server (zero config)

```bash
# Built-in safe defaults: blocks .env/SSH keys, rm -rf, prod K8s deletes, DROP TABLE
celguard wrap -- npx -y @modelcontextprotocol/server-filesystem .

# Use the Kubernetes MCP preset
celguard wrap --preset k8s -- npx -y kubernetes-mcp-server
```

Drop it directly into **Claude Desktop / Cursor** `mcp.json`:

```json
{
  "mcpServers": {
    "kubernetes": {
      "command": "celguard",
      "args": ["wrap", "--preset", "k8s", "--", "npx", "-y", "kubernetes-mcp-server"]
    }
  }
}
```

### 2. Reverse-proxy a remote HTTP/SSE MCP server

```bash
celguard proxy --listen :8090 --target http://localhost:8080 --policy celguard.yaml
```

### 3. Use as a Claude Code `PreToolUse` hook

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "",
        "hooks": [
          { "type": "command", "command": "celguard hook claude --preset default" }
        ]
      }
    ]
  }
}
```

### 4. Generate, customize, and unit-test policies offline

```bash
# Generate a starter policy (presets: default, k8s, github, postgres, filesystem)
celguard init --preset k8s --out celguard.yaml

# Run declarative offline unit tests (CI-ready)
celguard test policies/kubernetes-mcp.test.yaml

# Shadow-test rules without blocking + hot-reload on save
celguard wrap --policy celguard.yaml --dry-run --watch --audit-log audit.jsonl -- npx -y kubernetes-mcp-server

# Inspect audit summary & p50/p99 latency
celguard audit audit.jsonl
```

---

## Policy Syntax

Clean Kubernetes-style YAML with standard `cel-go` expressions and built-in security helpers (`isSecretPath`, `isDestructiveSQL`, `matchesGlob`):

```yaml
apiVersion: celguard.io/v1alpha1
kind: MCPPolicy
metadata:
  name: kubernetes-mcp-safe
spec:
  defaultAction: allow
  redact:
    enabled: true
    placeholder: "[REDACTED]"
  rules:
    - name: block-prod-delete-and-exec
      match: 'has(args.namespace) && string(args.namespace).matches("(?i)^(prod|production|kube-system)$")'
      deny: 'tool.name.matches("(?i).*(delete|exec|run|patch|apply|scale|drain).*")'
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
```

---

## Built-in Secret Redaction

Outbound MCP tool responses are scanned recursively before reaching the LLM:

* AWS Access Keys (`AKIA*` / `ASIA*`)
* GitHub Tokens (`ghp_*`, `gho_*`, `github_pat_*`)
* Anthropic (`sk-ant-*`) & OpenAI (`sk-*`, `sk-proj-*`) API Keys
* Slack Tokens (`xoxb-*`, `xoxp-*`)
* PEM Private Keys (`-----BEGIN ... PRIVATE KEY-----`)
* JWTs (`eyJ...`)
* `.env` secret assignments (`DATABASE_URL=...`, `*_SECRET=...`, `*_TOKEN=...`, `*_PASSWORD=...`)
* Plus any `customRegexes` defined in your policy YAML

---

## Benchmarks

Measured with `go test -bench=. -benchmem ./internal/engine` on AMD Ryzen 7 7435HS (Linux/amd64, Go 1.23) using pre-compiled `cel.Program` instances, `sync.Pool` activation reuse, and lock-free `atomic.Pointer` hot-reload:

| Benchmark | Latency | Memory / op |
| :--- | :---: | :---: |
| `BenchmarkEvaluateDefaultPreset` (4 CEL rules, deny path) | **79.5 µs/op** | 23.7 KB |
| `BenchmarkEvaluateAllowPath` (4 CEL rules, allow path) | **73.6 µs/op** | 15.2 KB |
| `BenchmarkEvaluateParallel` (concurrent tool calls) | **58.5 µs/op** | 23.6 KB |

---

## License

Apache-2.0 — see [LICENSE](LICENSE).
