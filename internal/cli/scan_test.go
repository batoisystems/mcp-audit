package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestScanSampleConfigFindsIssues(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"scan", "--path", "../../examples/sample-configs", "--format", "json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("scan exited with %d: %s", code, stderr.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte("MCP021")) {
		t.Fatalf("expected MCP021 finding in report: %s", stdout.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte("MCP040")) {
		t.Fatalf("expected MCP040 finding in report: %s", stdout.String())
	}
}

func TestFailOnHigh(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"scan", "--path", "../../examples/sample-configs", "--format", "json", "--fail-on", "high"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
}

func TestPolicySuppression(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"scan", "--path", "../../examples/sample-configs", "--format", "json", "--policy", "../../examples/sample-configs/mcp-audit-policy.yaml", "--fail-on", "none"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("scan exited with %d: %s", code, stderr.String())
	}
	if bytes.Contains(stdout.Bytes(), []byte("MCP080")) {
		t.Fatalf("expected policy to suppress MCP080: %s", stdout.String())
	}
}

func TestYAMLRules(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"scan", "--path", "../../examples/sample-configs", "--format", "json", "--rules", "../../examples/sample-configs/custom-rule.yaml"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("scan exited with %d: %s", code, stderr.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte("ORG001")) {
		t.Fatalf("expected custom YAML rule finding: %s", stdout.String())
	}
}

func TestBaselineSuppression(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"scan", "--path", "../../examples/sample-configs", "--format", "json", "--baseline", "../../examples/sample-configs/baseline.json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("scan exited with %d: %s", code, stderr.String())
	}
	if bytes.Contains(stdout.Bytes(), []byte(`"id": "MCP021"`)) {
		t.Fatalf("expected baseline to suppress MCP021: %s", stdout.String())
	}
}

func TestPolicyCheckCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"policy", "check", "--path", "../../examples/sample-configs", "--policy", "../../examples/sample-configs/mcp-audit-policy.yaml", "--fail-on", "none", "--format", "json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("policy check exited with %d: %s", code, stderr.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte("POL001")) {
		t.Fatalf("expected policy finding: %s", stdout.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte("POL007")) {
		t.Fatalf("expected registry policy finding: %s", stdout.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte("POL008")) {
		t.Fatalf("expected package registry policy finding: %s", stdout.String())
	}
}

func TestSBOMCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"sbom", "--path", "../../examples/sample-configs"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("sbom exited with %d: %s", code, stderr.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte(`"bomFormat": "CycloneDX"`)) {
		t.Fatalf("expected CycloneDX output: %s", stdout.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte("example/mcp-db")) {
		t.Fatalf("expected Docker image component: %s", stdout.String())
	}
}

func TestScanRefusesSymlinkOutput(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "mcp.json")
	outsidePath := filepath.Join(dir, "outside.md")
	reportPath := filepath.Join(dir, "report.md")
	if err := os.WriteFile(configPath, []byte(`{"mcpServers":{"safe":{"command":"node","args":["server.js"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsidePath, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsidePath, reportPath); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"scan", "--config", configPath, "--out", reportPath, "--quiet"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	contents, err := os.ReadFile(outsidePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "original" {
		t.Fatalf("symlink target was overwritten: %q", string(contents))
	}
}
