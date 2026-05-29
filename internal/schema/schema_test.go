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
		if payload["x-mcp-audit-schema-version"] == "" || payload["x-mcp-audit-compatibility"] == "" {
			t.Fatalf("%s missing v1 compatibility metadata", file)
		}
	}
}

func TestGeneratedArtifactsMatchSchemaContracts(t *testing.T) {
	chdir(t, "../..")
	target, err := config.LoadConfig("examples/sample-configs")
	if err != nil {
		t.Fatal(err)
	}
	result := report.NewResult(target, rules.NewEngine().Scan(target))
	assertObjectKeys(t, encodeReport(t, "json", result), "schema_version", "target", "findings", "summary")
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
	assertSBOMSchemaVersionProperty(t, out.Bytes())
	assertLegacyReportFixtureStillReadable(t)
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

func assertSBOMSchemaVersionProperty(t *testing.T, data []byte) {
	t.Helper()
	var payload struct {
		Metadata struct {
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatal(err)
	}
	for _, property := range payload.Metadata.Properties {
		if property.Name == "mcp-audit:schema_version" && property.Value == "mcp-audit.sbom.v1" {
			return
		}
	}
	t.Fatalf("missing SBOM schema version property: %s", string(data))
}

func assertLegacyReportFixtureStillReadable(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile("testdata/golden/sample.json")
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"target", "findings", "summary", "tool_count", "resource_count", "prompt_count"} {
		if _, ok := payload[key]; !ok {
			t.Fatalf("legacy report fixture missing compatibility key %q", key)
		}
	}
}
