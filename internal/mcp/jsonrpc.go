package mcp

import (
	"encoding/json"
	"fmt"

	"github.com/nishant-devv/celguard/internal/redact"
)

// RPCMessage is a minimal JSON-RPC 2.0 envelope used by MCP over stdio and HTTP.
type RPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError is a standard JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// ToolCallParams matches the MCP `tools/call` params payload.
type ToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

// PolicyDeniedCode is a custom JSON-RPC server error code indicating a celguard policy denial.
const PolicyDeniedCode = -32043

// BuildDeniedResponse constructs a JSON-RPC 2.0 error response that tells the LLM
// which policy rule blocked the tool call so it can safely self-correct.
func BuildDeniedResponse(id json.RawMessage, ruleName, message string) ([]byte, error) {
	resp := RPCMessage{
		JSONRPC: "2.0",
		ID:      id,
		Error: &RPCError{
			Code:    PolicyDeniedCode,
			Message: fmt.Sprintf("[celguard:%s] %s", ruleName, message),
			Data: map[string]any{
				"blocked_by": "celguard",
				"rule":       ruleName,
			},
		},
	}
	return json.Marshal(resp)
}

// ParseToolCall extracts tool name and arguments if msg is an MCP `tools/call` request.
func ParseToolCall(raw []byte) (msg RPCMessage, tool ToolCallParams, isToolCall bool) {
	if err := json.Unmarshal(raw, &msg); err != nil {
		return msg, tool, false
	}
	if msg.Method != "tools/call" || len(msg.Params) == 0 {
		return msg, tool, false
	}
	if err := json.Unmarshal(msg.Params, &tool); err != nil {
		return msg, tool, false
	}
	return msg, tool, tool.Name != ""
}

// FilterToolsListResponse removes tools from an MCP `tools/list` JSON-RPC response
// if the provided predicate returns true (i.e. tool is denied).
func FilterToolsListResponse(raw []byte, shouldBlock func(toolName string) bool) ([]byte, int) {
	if shouldBlock == nil {
		return raw, 0
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return raw, 0
	}
	res, ok := obj["result"].(map[string]any)
	if !ok || res == nil {
		return raw, 0
	}
	tools, ok := res["tools"].([]any)
	if !ok || len(tools) == 0 {
		return raw, 0
	}
	filtered := make([]any, 0, len(tools))
	removed := 0
	for _, item := range tools {
		tm, ok := item.(map[string]any)
		if !ok {
			filtered = append(filtered, item)
			continue
		}
		name, _ := tm["name"].(string)
		if name != "" && shouldBlock(name) {
			removed++
			continue
		}
		filtered = append(filtered, item)
	}
	if removed == 0 {
		return raw, 0
	}
	res["tools"] = filtered
	out, err := json.Marshal(obj)
	if err != nil {
		return raw, 0
	}
	return out, removed
}

// RedactResponsePayload scans all string fields inside a JSON-RPC response's `result`
// and replaces detected secrets. Returns the updated JSON bytes and any matched secret types.
func RedactResponsePayload(raw []byte, redactor *redact.Redactor) ([]byte, []string) {
	if redactor == nil {
		return raw, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return raw, nil
	}
	res, ok := obj["result"]
	if !ok || res == nil {
		return raw, nil
	}
	seen := make(map[string]struct{})
	sanitized, changed := redactWalk(res, redactor, seen)
	if !changed {
		return raw, nil
	}
	obj["result"] = sanitized
	out, err := json.Marshal(obj)
	if err != nil {
		return raw, nil
	}
	hits := make([]string, 0, len(seen))
	for k := range seen {
		hits = append(hits, k)
	}
	return out, hits
}

func redactWalk(v any, r *redact.Redactor, seen map[string]struct{}) (any, bool) {
	switch val := v.(type) {
	case string:
		out, hits := r.Redact(val)
		if len(hits) == 0 {
			return val, false
		}
		for _, h := range hits {
			seen[h] = struct{}{}
		}
		return out, true
	case []any:
		changed := false
		for i, item := range val {
			nv, ch := redactWalk(item, r, seen)
			if ch {
				val[i] = nv
				changed = true
			}
		}
		return val, changed
	case map[string]any:
		changed := false
		for k, item := range val {
			nv, ch := redactWalk(item, r, seen)
			if ch {
				val[k] = nv
				changed = true
			}
		}
		return val, changed
	default:
		return v, false
	}
}
