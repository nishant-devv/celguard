package mcp

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/nishant-devv/celguard/internal/audit"
	"github.com/nishant-devv/celguard/internal/engine"
	"github.com/nishant-devv/celguard/internal/policy"
	"github.com/nishant-devv/celguard/internal/redact"
)

// HTTPProxy is a reverse proxy for Streamable HTTP / SSE MCP servers.
type HTTPProxy struct {
	Target   *url.URL
	Engine   *engine.Engine
	Redactor *redact.Redactor
	Audit    *audit.Logger
	DryRun   bool
}

// NewHTTPProxy constructs an HTTPProxy forwarding traffic to targetURL.
func NewHTTPProxy(targetURL string, eng *engine.Engine, red *redact.Redactor, aud *audit.Logger, dryRun bool) (*HTTPProxy, error) {
	u, err := url.Parse(targetURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream MCP URL %q", targetURL)
	}
	return &HTTPProxy{
		Target:   u,
		Engine:   eng,
		Redactor: red,
		Audit:    aud,
		DryRun:   dryRun,
	}, nil
}

// Handler returns an http.Handler that intercepts JSON-RPC POST requests and redacts JSON/SSE responses.
func (p *HTTPProxy) Handler() http.Handler {
	rp := httputil.NewSingleHostReverseProxy(p.Target)
	rp.ModifyResponse = func(resp *http.Response) error {
		if p.Redactor == nil {
			return nil
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "text/event-stream") {
			pr, pw := io.Pipe()
			origBody := resp.Body
			go func() {
				defer origBody.Close()
				defer pw.Close()
				sc := bufio.NewScanner(origBody)
				sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
				for sc.Scan() {
					line := sc.Bytes()
					if bytes.HasPrefix(line, []byte("data:")) {
						payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
						start := time.Now()
						sanitized, hits := RedactResponsePayload(payload, p.Redactor)
						if len(hits) > 0 && p.Audit != nil {
							p.Audit.Log(audit.Event{
								Direction:     "outbound",
								Server:        p.Target.Host,
								Tool:          "sse-response",
								Action:        "redact",
								LatencyMicros: time.Since(start).Microseconds(),
								RedactedTypes: hits,
							})
						}
						line = append([]byte("data: "), sanitized...)
					}
					if _, err := pw.Write(append(line, '\n')); err != nil {
						return
					}
				}
			}()
			resp.Body = pr
			resp.ContentLength = -1
			resp.Header.Del("Content-Length")
			return nil
		}
		if !strings.Contains(ct, "application/json") {
			return nil
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		start := time.Now()
		sanitized, hits := RedactResponsePayload(body, p.Redactor)
		if len(hits) > 0 && p.Audit != nil {
			p.Audit.Log(audit.Event{
				Direction:     "outbound",
				Server:        p.Target.Host,
				Tool:          "response",
				Action:        "redact",
				LatencyMicros: time.Since(start).Microseconds(),
				RedactedTypes: hits,
			})
		}
		resp.Body = io.NopCloser(bytes.NewReader(sanitized))
		resp.ContentLength = int64(len(sanitized))
		resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(sanitized)))
		return nil
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.Body != nil {
			body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
			_ = r.Body.Close()
			if err != nil {
				http.Error(w, "failed to read request body", http.StatusBadRequest)
				return
			}
			msg, tc, isToolCall := ParseToolCall(body)
			if isToolCall {
				dec := p.Engine.Evaluate(engine.EvalInput{
					Server: p.Target.Host,
					Method: msg.Method,
					Tool:   tc.Name,
					Args:   tc.Arguments,
				})
				if p.Audit != nil {
					p.Audit.Log(audit.Event{
						Direction:     "inbound",
						Server:        p.Target.Host,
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
					denied, err := BuildDeniedResponse(msg.ID, dec.RuleName, dec.Message)
					if err == nil {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusOK) // JSON-RPC 2.0 errors use HTTP 200
						_, _ = w.Write(denied)
						return
					}
				}
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		rp.ServeHTTP(w, r)
	})
}
