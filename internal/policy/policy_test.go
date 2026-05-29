package policy

import (
	"testing"
	"time"

	"github.com/batoisystems/mcp-audit/internal/rules"
)

func TestApplySuppressions(t *testing.T) {
	findings := []rules.Finding{
		{ID: "MCP001", Target: "unsafe.run_shell"},
		{ID: "MCP021", Target: "unsafe"},
	}
	policy := Policy{Suppressions: []Suppression{{ID: "MCP001", Target: "run_shell", Expires: "2026-12-31"}}}
	filtered := Apply(findings, policy, time.Date(2026, 5, 29, 0, 0, 0, 0, time.UTC))
	if len(filtered) != 1 || filtered[0].ID != "MCP021" {
		t.Fatalf("unexpected filtered findings: %#v", filtered)
	}
}

func TestExpiredSuppressionDoesNotApply(t *testing.T) {
	findings := []rules.Finding{{ID: "MCP001", Target: "unsafe.run_shell"}}
	policy := Policy{Suppressions: []Suppression{{ID: "MCP001", Expires: "2025-12-31"}}}
	filtered := Apply(findings, policy, time.Date(2026, 5, 29, 0, 0, 0, 0, time.UTC))
	if len(filtered) != 1 {
		t.Fatalf("expected expired suppression to be ignored")
	}
}

func TestBaselineSuppressions(t *testing.T) {
	findings := []rules.Finding{
		{ID: "MCP001", Target: "unsafe.run_shell"},
		{ID: "MCP021", Target: "unsafe"},
	}
	baseline := Baseline{Suppressions: []Suppression{{ID: "MCP021", Target: "unsafe", Expires: "2026-12-31"}}}
	filtered := ApplyBaseline(findings, baseline, time.Date(2026, 5, 29, 0, 0, 0, 0, time.UTC))
	if len(filtered) != 1 || filtered[0].ID != "MCP001" {
		t.Fatalf("unexpected baseline filtered findings: %#v", filtered)
	}
}
