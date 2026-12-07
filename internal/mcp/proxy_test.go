package mcp_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nishant-devv/celguard/internal/engine"
	"github.com/nishant-devv/celguard/internal/mcp"
	"github.com/nishant-devv/celguard/internal/policy"
	"github.com/nishant-devv/celguard/internal/redact"
)

func TestStdioProxyBlocksDeniedAndRedactsResponses(t *testing.T) {
	pf, err := policy.LoadPreset("k8s")
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(pf)
	if err != nil {
		t.Fatal(err)
	}
	red, err := redact.New(true, "[REDACTED]", nil)
	if err != nil {
		t.Fatal(err)
	}

	// In-process mock MCP server connected via io.Pipe
	serverInR, serverInW := io.Pipe()
	serverOutR, serverOutW := io.Pipe()

	go func() {
		defer serverOutW.Close()
		sc := bufio.NewScanner(serverInR)
		for sc.Scan() {
			var req mcp.RPCMessage
			_ = json.Unmarshal(sc.Bytes(), &req)
			resp := map[string]any{
				"jsonrpc": "2.0",
				"id":      json.RawMessage(req.ID),
				"result": map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": "pod log: AWS_KEY=AKIAIOSFODNN7EXAMPLE"},
					},
				},
			}
			b, _ := json.Marshal(resp)
			_, _ = serverOutW.Write(append(b, '\n'))
		}
	}()

	clientInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"k8s_delete_pod","arguments":{"namespace":"prod","name":"api-1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"k8s_pod_logs","arguments":{"namespace":"prod","name":"api-1"}}}`,
	}, "\n") + "\n"

	var clientOutput bytes.Buffer
	proxy := &mcp.StdioProxy{
		Engine:   eng,
		Redactor: red,
		Server:   "mock-k8s-mcp",
	}

	if err := proxy.ProxyStreams(strings.NewReader(clientInput), &clientOutput, serverInW, serverOutR); err != nil {
		t.Fatalf("ProxyStreams: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(clientOutput.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses, got %d:\n%s", len(lines), clientOutput.String())
	}

	// One response must be a JSON-RPC error for id:1, and one must be redacted result for id:2.
	var sawDenied, sawRedacted bool
	for _, line := range lines {
		var msg mcp.RPCMessage
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			t.Fatalf("invalid json response: %v", err)
		}
		if string(msg.ID) == "1" {
			if msg.Error == nil || msg.Error.Code != mcp.PolicyDeniedCode {
				t.Fatalf("expected policy denial for id=1, got %s", line)
			}
			sawDenied = true
		}
		if string(msg.ID) == "2" {
			if strings.Contains(line, "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(line, "[REDACTED]") {
				t.Fatalf("expected AWS key to be redacted for id=2, got %s", line)
			}
			sawRedacted = true
		}
	}
	if !sawDenied || !sawRedacted {
		t.Fatalf("missing expected responses: sawDenied=%v sawRedacted=%v", sawDenied, sawRedacted)
	}
}

func TestHTTPProxyBlocksAndRedacts(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"text":"token=ghp_1234567890abcdefghijklmnop"}}`))
	}))
	defer upstream.Close()

	pf, _ := policy.LoadPreset("k8s")
	eng, _ := engine.New(pf)
	red, _ := redact.New(true, "[REDACTED]", nil)
	hp, err := mcp.NewHTTPProxy(upstream.URL, eng, red, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(hp.Handler())
	defer proxySrv.Close()

	// 1. Denied call never hits upstream
	resp1, err := http.Post(proxySrv.URL, "application/json", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"k8s_delete_pod","arguments":{"namespace":"prod"}}}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if !strings.Contains(string(body1), "block-prod-delete-and-exec") {
		t.Fatalf("expected denial, got %s", string(body1))
	}

	// 2. Allowed call returns redacted upstream payload
	resp2, err := http.Post(proxySrv.URL, "application/json", strings.NewReader(
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"k8s_pod_logs","arguments":{"namespace":"dev"}}}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if strings.Contains(string(body2), "ghp_1234567890") || !strings.Contains(string(body2), "[REDACTED]") {
		t.Fatalf("expected redacted token, got %s", string(body2))
	}
}

func TestClaudeHookEvaluation(t *testing.T) {
	pf, _ := policy.LoadPreset("default")
	eng, _ := engine.New(pf)

	code, fb, err := mcp.EvaluateClaudeHook(
		strings.NewReader(`{"tool_name":"Read","tool_input":{"file_path":"/project/.env"}}`),
		eng, nil, false,
	)
	if err != nil {
		t.Fatal(err)
	}
	if code != 2 || !strings.Contains(fb, "block-secret-files") {
		t.Fatalf("expected exit 2 with block-secret-files, got code=%d fb=%q", code, fb)
	}

	code2, _, err := mcp.EvaluateClaudeHook(
		strings.NewReader(`{"tool_name":"Read","tool_input":{"file_path":"/project/main.go"}}`),
		eng, nil, false,
	)
	if err != nil || code2 != 0 {
		t.Fatalf("expected allow (code 0), got code=%d err=%v", code2, err)
	}
}

func TestSSERedactionAndToolsListFilter(t *testing.T) {
	// 1. SSE redaction
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"text\":\"key=AKIAIOSFODNN7EXAMPLE\"}}\n\n"))
	}))
	defer upstream.Close()

	pf, _ := policy.LoadPreset("k8s")
	eng, _ := engine.New(pf)
	red, _ := redact.New(true, "[REDACTED]", nil)
	hp, _ := mcp.NewHTTPProxy(upstream.URL, eng, red, nil, false)
	proxySrv := httptest.NewServer(hp.Handler())
	defer proxySrv.Close()

	resp, err := http.Get(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(string(body), "[REDACTED]") {
		t.Fatalf("expected SSE payload to be redacted, got %s", string(body))
	}

	// 2. tools/list filtering
	rawTools := []byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"k8s_pod_logs"},{"name":"k8s_delete_pod"}]}}`)
	filtered, removed := mcp.FilterToolsListResponse(rawTools, func(name string) bool {
		return name == "k8s_delete_pod"
	})
	if removed != 1 || strings.Contains(string(filtered), "k8s_delete_pod") {
		t.Fatalf("expected k8s_delete_pod to be filtered, removed=%d out=%s", removed, string(filtered))
	}
}
