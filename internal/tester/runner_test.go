package tester_test

import (
	"path/filepath"
	"testing"

	"github.com/nishant-devv/celguard/internal/tester"
)

func TestKubernetesPolicySuite(t *testing.T) {
	results, err := tester.RunFile(filepath.Join("..", "..", "policies", "kubernetes-mcp.test.yaml"))
	if err != nil {
		t.Fatalf("RunFile: %v", err)
	}
	if len(results) == 0 {
		t.Fatal("expected test cases")
	}
	for _, r := range results {
		if !r.Passed {
			t.Errorf("case %q failed: %s", r.Name, r.Detail)
		}
	}
}
