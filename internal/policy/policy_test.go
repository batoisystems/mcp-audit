package policy

import (
	"os"
	"testing"
	"time"

	"github.com/batoisystems/mcp-audit/internal/mcp"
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

func TestBlankSuppressionDoesNotApply(t *testing.T) {
	findings := []rules.Finding{{ID: "MCP001", Target: "unsafe.run_shell"}}
	policy := Policy{Suppressions: []Suppression{{Reason: "blank should not suppress all"}}}
	filtered := Apply(findings, policy, time.Date(2026, 5, 29, 0, 0, 0, 0, time.UTC))
	if len(filtered) != 1 {
		t.Fatalf("blank suppression should not apply: %#v", filtered)
	}
}

func TestLoadRejectsBlankSuppression(t *testing.T) {
	path := t.TempDir() + "/policy.yaml"
	if err := os.WriteFile(path, []byte("suppressions:\n  - reason: blank\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatalf("expected blank suppression to be rejected")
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

func TestEvaluateRegistryTrustPolicies(t *testing.T) {
	target := mcp.ScanTarget{Servers: []mcp.Server{
		{
			Name:       "container",
			Image:      "evil.example/mcp/server:1.0.0",
			SourcePath: "docker-compose.yml",
		},
		{
			Name:       "npm",
			SourcePath: "package.json",
			PackageRefs: []mcp.PackageRef{{
				Type:     "npm",
				Name:     "unsafe-mcp",
				Version:  "1.0.0",
				Registry: "npmjs.com",
			}},
		},
		{
			Name:       "go",
			SourcePath: "go.mod",
			PackageRefs: []mcp.PackageRef{{
				Type:     "go",
				Name:     "example.com/mcp",
				Version:  "v1.2.3",
				Registry: "proxy.golang.org",
			}},
		},
		{
			Name:       "github-release",
			SourcePath: "mcp.json",
			PackageRefs: []mcp.PackageRef{{
				Type:     "github-release",
				Name:     "owner/mcp",
				Version:  "v1.2.3",
				Registry: "github.com",
			}},
		},
	}}
	findings := Evaluate(target, Policy{AllowedRegistries: []string{"ghcr.io", "proxy.golang.org"}})
	assertFindingIDs(t, findings, map[string]int{"POL007": 1, "POL008": 2})
}

func TestEvaluateAllowsApprovedPackageAndContainerRegistries(t *testing.T) {
	target := mcp.ScanTarget{Servers: []mcp.Server{
		{
			Name:       "container",
			Image:      "ghcr.io/batoisystems/mcp:1.0.0",
			SourcePath: "docker-compose.yml",
		},
		{
			Name:       "npm",
			SourcePath: "package.json",
			PackageRefs: []mcp.PackageRef{{
				Type:     "npm",
				Name:     "safe-mcp",
				Version:  "1.0.0",
				Registry: "npmjs.com",
			}},
		},
	}}
	findings := Evaluate(target, Policy{AllowedRegistries: []string{"ghcr.io", "npmjs.com"}})
	if len(findings) != 0 {
		t.Fatalf("expected no registry policy findings, got %#v", findings)
	}
}

func assertFindingIDs(t *testing.T, findings []rules.Finding, expected map[string]int) {
	t.Helper()
	counts := map[string]int{}
	for _, finding := range findings {
		counts[finding.ID]++
	}
	for id, count := range expected {
		if counts[id] != count {
			t.Fatalf("expected %s count %d, got %d in %#v", id, count, counts[id], findings)
		}
	}
}
