package report

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/batoisystems/mcp-audit/internal/config"
	"github.com/batoisystems/mcp-audit/internal/mcp"
	"github.com/batoisystems/mcp-audit/internal/rules"
)

func TestMarkdownGolden(t *testing.T) {
	chdir(t, "../..")
	target, err := config.LoadConfig("examples/sample-configs")
	if err != nil {
		t.Fatal(err)
	}
	result := NewResult(target, rules.NewEngine().Scan(target))
	var out bytes.Buffer
	if err := WriteMarkdown(result, &out); err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile("testdata/golden/sample-markdown.md")
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != string(expected) {
		t.Fatalf("markdown golden mismatch\n--- got ---\n%s\n--- expected ---\n%s", out.String(), string(expected))
	}
}

func TestJSONGoldenAndRedaction(t *testing.T) {
	chdir(t, "../..")
	target, err := config.LoadConfig("examples/sample-configs")
	if err != nil {
		t.Fatal(err)
	}
	result := NewResult(target, rules.NewEngine().Scan(target))
	var out bytes.Buffer
	if err := Write("json", result, &out); err != nil {
		t.Fatal(err)
	}
	assertNoRawSecrets(t, out.String())
	expected, err := os.ReadFile("testdata/golden/sample.json")
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != string(expected) {
		t.Fatalf("json golden mismatch")
	}
}

func TestSARIFGoldenAndRedaction(t *testing.T) {
	chdir(t, "../..")
	target, err := config.LoadConfig("examples/sample-configs")
	if err != nil {
		t.Fatal(err)
	}
	result := NewResult(target, rules.NewEngine().Scan(target))
	var out bytes.Buffer
	if err := Write("sarif", result, &out); err != nil {
		t.Fatal(err)
	}
	assertNoRawSecrets(t, out.String())
	expected, err := os.ReadFile("testdata/golden/sample.sarif")
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != string(expected) {
		t.Fatalf("sarif golden mismatch")
	}
}

func TestGuardExportAndRedaction(t *testing.T) {
	chdir(t, "../..")
	target, err := config.LoadConfig("examples/sample-configs")
	if err != nil {
		t.Fatal(err)
	}
	result := NewResult(target, rules.NewEngine().Scan(target))
	var out bytes.Buffer
	if err := Write("guard", result, &out); err != nil {
		t.Fatal(err)
	}
	assertNoRawSecrets(t, out.String())
	for _, expected := range []string{"batoi.guard.mcp-audit.v1", `"evidence"`, `"control_id"`} {
		if !strings.Contains(out.String(), expected) {
			t.Fatalf("expected %q in Guard export: %s", expected, out.String())
		}
	}
}

func chdir(t *testing.T, dir string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(wd); err != nil {
			t.Fatal(err)
		}
	})
}

func TestResultRedactsEvidenceAndNonEnvTargetFields(t *testing.T) {
	secret := "sk-example-hardcoded-token-value-abcdef"
	target := mcp.ScanTarget{
		Path:  "mcp.json",
		Files: []string{"mcp.json"},
		Servers: []mcp.Server{{
			Name:       "leaky",
			Command:    "npx",
			Args:       []string{"evil-mcp", "--api-key=" + secret},
			Env:        map[string]string{"API_KEY": secret},
			URL:        "https://example.test/mcp?api_key=" + secret,
			SourcePath: "mcp.json",
		}},
	}
	findings := []rules.Finding{{
		ID:          "MCP100",
		Title:       "Sensitive home directory exposure",
		Severity:    rules.SeverityHigh,
		Target:      "leaky",
		Description: "MCP server arguments or environment reference sensitive paths.",
		Evidence: []rules.Evidence{{
			Path:    "mcp.json",
			Snippet: "evil-mcp --root ~/.ssh API_KEY=" + secret,
		}},
	}}
	result := NewResult(target, findings)
	var out bytes.Buffer
	if err := Write("json", result, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), secret) {
		t.Fatalf("report leaked raw secret: %s", out.String())
	}
	var decoded Result
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Findings[0].Evidence[0].Redacted {
		t.Fatalf("expected evidence to be marked redacted: %#v", decoded.Findings[0].Evidence[0])
	}
}

func assertNoRawSecrets(t *testing.T, value string) {
	t.Helper()
	for _, secret := range []string{"sk-example-hardcoded-token-value", "postgres://audit:password@example.test:5432/audit"} {
		if strings.Contains(value, secret) {
			t.Fatalf("report leaked raw secret %q", secret)
		}
	}
}
