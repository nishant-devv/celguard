package mcp

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/nishant-devv/celguard/internal/audit"
	"github.com/nishant-devv/celguard/internal/engine"
	"github.com/nishant-devv/celguard/internal/policy"
)

// ClaudePreToolUsePayload matches the JSON stdin payload sent by Claude Code PreToolUse hooks.
type ClaudePreToolUsePayload struct {
	SessionID string         `json:"session_id,omitempty"`
	ToolName  string         `json:"tool_name"`
	ToolInput map[string]any `json:"tool_input"`
}

// EvaluateClaudeHook reads a Claude Code PreToolUse JSON payload from r, evaluates it
// against eng, and returns the exit code (0 = allow, 2 = block) and optional stderr feedback.
func EvaluateClaudeHook(r io.Reader, eng *engine.Engine, aud *audit.Logger, dryRun bool) (exitCode int, feedback string, err error) {
	data, err := io.ReadAll(io.LimitReader(r, 8*1024*1024))
	if err != nil {
		return 0, "", fmt.Errorf("reading hook stdin: %w", err)
	}
	var payload ClaudePreToolUsePayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return 0, "", fmt.Errorf("parsing Claude PreToolUse JSON: %w", err)
	}
	dec := eng.Evaluate(engine.EvalInput{
		Server: "claude-code",
		Method: "PreToolUse",
		Tool:   payload.ToolName,
		Args:   payload.ToolInput,
	})
	if aud != nil {
		aud.Log(audit.Event{
			Direction:     "inbound",
			Server:        "claude-code",
			Method:        "PreToolUse",
			Tool:          payload.ToolName,
			Action:        string(dec.Action),
			Rule:          dec.RuleName,
			Message:       dec.Message,
			DryRun:        dryRun,
			LatencyMicros: dec.Duration.Microseconds(),
		})
	}
	if dec.Action == policy.ActionDeny && !dryRun {
		return 2, fmt.Sprintf("[celguard:%s] %s", dec.RuleName, dec.Message), nil
	}
	return 0, "", nil
}
