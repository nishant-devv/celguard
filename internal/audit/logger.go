package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"sync"
	"time"
)

// Event is a single structured audit record emitted by celguard.
type Event struct {
	Timestamp     time.Time `json:"timestamp"`
	Direction     string    `json:"direction"` // "inbound" or "outbound"
	Server        string    `json:"server,omitempty"`
	Method        string    `json:"method,omitempty"`
	Tool          string    `json:"tool,omitempty"`
	Action        string    `json:"action"` // allow, deny, warn, audit, redact
	Rule          string    `json:"rule,omitempty"`
	Message       string    `json:"message,omitempty"`
	DryRun        bool      `json:"dry_run,omitempty"`
	LatencyMicros int64     `json:"latency_us"`
	RedactedTypes []string  `json:"redacted_types,omitempty"`
}

// Logger writes structured JSONL events to an optional file and colorized lines to stderr.
type Logger struct {
	mu      sync.Mutex
	file    *os.File
	stderr  io.Writer
	quiet   bool
	noColor bool
}

// New creates a Logger. If logPath is empty, only stderr output is produced.
func New(logPath string, stderr io.Writer, quiet bool) (*Logger, error) {
	var f *os.File
	if logPath != "" {
		var err error
		f, err = os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("opening audit log %q: %w", logPath, err)
		}
	}
	return &Logger{
		file:    f,
		stderr:  stderr,
		quiet:   quiet,
		noColor: os.Getenv("NO_COLOR") != "",
	}, nil
}

// Close closes the underlying audit file if opened.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

// Log records an Event to JSONL and prints a concise status line to stderr.
func (l *Logger) Log(ev Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file != nil {
		if b, err := json.Marshal(ev); err == nil {
			_, _ = l.file.Write(append(b, '\n'))
		}
	}
	if !l.quiet && l.stderr != nil {
		_, _ = fmt.Fprintln(l.stderr, l.formatLine(ev))
	}
}

func (l *Logger) formatLine(ev Event) string {
	tag := ev.Action
	if ev.DryRun && ev.Action == "deny" {
		tag = "DRY-DENY"
	}
	switch ev.Action {
	case "deny":
		tag = l.color("31;1", fmt.Sprintf("[%s]", tag))
	case "warn":
		tag = l.color("33;1", "[WARN]")
	case "redact":
		tag = l.color("35;1", "[REDACT]")
	default:
		tag = l.color("32", "[ALLOW]")
	}

	detail := ""
	if ev.Rule != "" {
		detail = fmt.Sprintf(" rule=%s", ev.Rule)
	}
	if len(ev.RedactedTypes) > 0 {
		detail += fmt.Sprintf(" secrets=%v", ev.RedactedTypes)
	}
	if ev.Message != "" && (ev.Action == "deny" || ev.Action == "warn") {
		detail += fmt.Sprintf(" msg=%q", ev.Message)
	}
	return fmt.Sprintf("celguard %s tool=%s%s (%dµs)", tag, ev.Tool, detail, ev.LatencyMicros)
}

func (l *Logger) color(code, s string) string {
	if l.noColor {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

// Summary aggregates metrics from a JSONL audit log file.
type Summary struct {
	Total     int
	Allowed   int
	Denied    int
	Warned    int
	Redacted  int
	P50Micros int64
	P99Micros int64
	TopRules  map[string]int
}

// SummarizeFile reads a JSONL audit log and computes counts and latency percentiles.
func SummarizeFile(path string) (*Summary, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	s := &Summary{TopRules: make(map[string]int)}
	var latencies []int64

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		s.Total++
		switch ev.Action {
		case "allow":
			s.Allowed++
		case "deny":
			s.Denied++
		case "warn":
			s.Warned++
		case "redact":
			s.Redacted++
		}
		if ev.Rule != "" {
			s.TopRules[ev.Rule]++
		}
		latencies = append(latencies, ev.LatencyMicros)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(latencies) > 0 {
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		s.P50Micros = latencies[len(latencies)/2]
		idx99 := int(float64(len(latencies)-1) * 0.99)
		s.P99Micros = latencies[idx99]
	}
	return s, nil
}
