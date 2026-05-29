package report

import (
	"bytes"
	"os"
	"testing"

	"github.com/batoi/mcp-audit/internal/config"
	"github.com/batoi/mcp-audit/internal/rules"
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
