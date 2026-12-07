package mcp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"

	"github.com/nishant-devv/celguard/internal/audit"
	"github.com/nishant-devv/celguard/internal/engine"
	"github.com/nishant-devv/celguard/internal/policy"
	"github.com/nishant-devv/celguard/internal/redact"
)

// StdioProxy intercepts newline-delimited JSON-RPC 2.0 MCP traffic between
// an AI client (stdin/stdout) and a downstream MCP server subprocess.
type StdioProxy struct {
	Engine   *engine.Engine
	Redactor *redact.Redactor
	Audit    *audit.Logger
	Server   string
	DryRun   bool
}

// RunCommand spawns command[0] with command[1:] and proxies clientIn/clientOut through celguard.
func (p *StdioProxy) RunCommand(ctx context.Context, command []string, clientIn io.Reader, clientOut, errOut io.Writer) error {
	if len(command) == 0 {
		return fmt.Errorf("no downstream MCP server command specified")
	}
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Stderr = errOut

	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("creating server stdin pipe: %w", err)
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("creating server stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting MCP server %q: %w", command[0], err)
	}

	if p.Server == "" {
		p.Server = command[0]
	}

	proxyErr := p.ProxyStreams(clientIn, clientOut, serverIn, serverOut)
	_ = serverIn.Close()
	waitErr := cmd.Wait()
	if proxyErr != nil {
		return proxyErr
	}
	return waitErr
}

// ProxyStreams bridges clientIn/clientOut with serverIn/serverOut, enforcing CEL policies
// on inbound `tools/call` requests and redacting secrets from outbound responses.
func (p *StdioProxy) ProxyStreams(clientIn io.Reader, clientOut io.Writer, serverIn io.Writer, serverOut io.Reader) error {
	var outMu sync.Mutex
	writeClient := func(line []byte) error {
		outMu.Lock()
		defer outMu.Unlock()
		_, err := clientOut.Write(append(line, '\n'))
		return err
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	// Server -> Client (response redaction)
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(serverOut)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			raw := append([]byte(nil), sc.Bytes()...)
			start := time.Now()
			sanitized, hits := RedactResponsePayload(raw, p.Redactor)
			if len(hits) > 0 && p.Audit != nil {
				p.Audit.Log(audit.Event{
					Direction:     "outbound",
					Server:        p.Server,
					Tool:          "response",
					Action:        "redact",
					LatencyMicros: time.Since(start).Microseconds(),
					RedactedTypes: hits,
				})
			}
			if err := writeClient(sanitized); err != nil {
				errCh <- err
				return
			}
		}
		if err := sc.Err(); err != nil {
			errCh <- err
		}
	}()

	// Client -> Server (CEL policy evaluation)
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(clientIn)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			raw := append([]byte(nil), sc.Bytes()...)
			msg, tc, isToolCall := ParseToolCall(raw)
			if isToolCall {
				dec := p.Engine.Evaluate(engine.EvalInput{
					Server: p.Server,
					Method: msg.Method,
					Tool:   tc.Name,
					Args:   tc.Arguments,
				})
				if p.Audit != nil {
					p.Audit.Log(audit.Event{
						Direction:     "inbound",
						Server:        p.Server,
						Method:        msg.Method,
						Tool:          tc.Name,
						Action:        string(dec.Action),
						Rule:          dec.RuleName,
						Message:       dec.Message,
						DryRun:        p.DryRun,
						LatencyMicros: dec.Duration.Microseconds(),
					})
				}
				if dec.Action == policy.ActionDeny && !p.DryRun {
					if len(msg.ID) > 0 {
						denied, err := BuildDeniedResponse(msg.ID, dec.RuleName, dec.Message)
						if err == nil {
							_ = writeClient(denied)
						}
					}
					continue
				}
			}
			if _, err := serverIn.Write(append(raw, '\n')); err != nil {
				errCh <- err
				return
			}
		}
		if err := sc.Err(); err != nil {
			errCh <- err
		}
		if closer, ok := serverIn.(io.Closer); ok {
			_ = closer.Close()
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}
