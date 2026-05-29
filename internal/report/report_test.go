package report

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/batoisystems/mcp-audit/internal/config"
	"github.com/batoisystems/mcp-audit/internal/rules"
)

func TestMarkdownGolden(t *testing.T) {
	t.Chdir("../..")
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
	t.Chdir("../..")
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
	t.Chdir("../..")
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
	t.Chdir("../..")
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

func assertNoRawSecrets(t *testing.T, value string) {
	t.Helper()
	for _, secret := range []string{"sk-example-hardcoded-token-value", "postgres://audit:password@example.test:5432/audit"} {
		if strings.Contains(value, secret) {
			t.Fatalf("report leaked raw secret %q", secret)
		}
	}
}
