package cli

import (
	"bytes"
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
