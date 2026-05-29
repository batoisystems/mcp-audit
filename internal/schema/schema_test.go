package schema

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/batoisystems/mcp-audit/internal/config"
	"github.com/batoisystems/mcp-audit/internal/report"
	"github.com/batoisystems/mcp-audit/internal/rules"
	"github.com/batoisystems/mcp-audit/internal/sbom"
)

func TestSchemaFilesAreValidJSON(t *testing.T) {
	files, err := filepath.Glob("../../schemas/*.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("expected schema files")
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.Unmarshal(data, &payload); err != nil {
			t.Fatalf("%s is not valid JSON: %v", file, err)
		}
		if payload["$schema"] == "" || payload["title"] == "" {
			t.Fatalf("%s missing schema metadata", file)
		}
	}
}

func TestGeneratedArtifactsMatchSchemaContracts(t *testing.T) {
	t.Chdir("../..")
	target, err := config.LoadConfig("examples/sample-configs")
	if err != nil {
		t.Fatal(err)
	}
	result := report.NewResult(target, rules.NewEngine().Scan(target))
	assertObjectKeys(t, encodeReport(t, "json", result), "target", "findings", "summary")
	assertObjectKeys(t, encodeReport(t, "guard", result), "schema_version", "tool", "asset", "evidence")
	bom, err := sbom.Generate("examples/sample-configs", time.Date(2026, 5, 29, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := sbom.WriteJSON(bom, &out); err != nil {
		t.Fatal(err)
	}
	assertObjectKeys(t, out.Bytes(), "bomFormat", "specVersion", "metadata", "components")
}

func encodeReport(t *testing.T, format string, result report.Result) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := report.Write(format, result, &out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func assertObjectKeys(t *testing.T, data []byte, keys ...string) {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if _, ok := payload[key]; !ok {
			t.Fatalf("missing key %q in %s", key, string(data))
		}
	}
}
