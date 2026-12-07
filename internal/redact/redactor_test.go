package redact_test

import (
	"strings"
	"testing"

	"github.com/nishant-devv/celguard/internal/redact"
)

func TestRedactorDetectsSecrets(t *testing.T) {
	r, err := redact.New(true, "[REDACTED]", []string{`CUSTOM-[0-9]{6}`})
	if err != nil {
		t.Fatal(err)
	}

	input := strings.Join([]string{
		"AWS: AKIAIOSFODNN7EXAMPLE",
		"GH: ghp_1234567890abcdefghijklmnop",
		"OPENAI: sk-proj-abcdefghijklmnopqrstuvwxyz1234",
		"ANTHROPIC: sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
		"DATABASE_URL=postgres://admin:supersecret@db.internal:5432/prod",
		"CUSTOM: CUSTOM-987654",
		"SAFE: hello world",
	}, "\n")

	out, hits := r.Redact(input)
	if len(hits) < 6 {
		t.Fatalf("expected >=6 secret hits, got %v", hits)
	}
	for _, leaked := range []string{"AKIAIOSFODNN7EXAMPLE", "ghp_1234567890", "supersecret", "CUSTOM-987654"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("secret %q was not redacted:\n%s", leaked, out)
		}
	}
	if !strings.Contains(out, "SAFE: hello world") {
		t.Fatalf("non-secret line altered:\n%s", out)
	}
}
