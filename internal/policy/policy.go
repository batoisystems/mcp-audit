package policy

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/batoisystems/mcp-audit/internal/mcp"
	"github.com/batoisystems/mcp-audit/internal/rules"
	"github.com/batoisystems/mcp-audit/internal/util"
	"gopkg.in/yaml.v3"
)

type Policy struct {
	Version           string         `yaml:"version"`
	FailOn            rules.Severity `yaml:"fail_on"`
	BlockedTools      []string       `yaml:"blocked_tools"`
	RestrictedPaths   []string       `yaml:"restricted_paths"`
	AllowedDomains    []string       `yaml:"allowed_network_domains"`
	AllowedRegistries []string       `yaml:"allowed_registries"`
	Require           Requirements   `yaml:"require"`
	Suppressions      []Suppression  `yaml:"suppressions"`
}

type Requirements struct {
	AuthForHTTP          bool `yaml:"auth_for_http"`
	PinnedPackages       bool `yaml:"pinned_packages"`
	ToolSideEffectLabels bool `yaml:"tool_side_effect_labels"`
	NoHardcodedSecrets   bool `yaml:"no_hardcoded_secrets"`
}

type Suppression struct {
	ID      string `yaml:"id" json:"id"`
	Target  string `yaml:"target" json:"target"`
	Reason  string `yaml:"reason" json:"reason"`
	Expires string `yaml:"expires" json:"expires"`
}

func Load(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	var policy Policy
	if err := yaml.Unmarshal(data, &policy); err != nil {
		return Policy{}, err
	}
	if err := validateSuppressions(policy.Suppressions); err != nil {
		return Policy{}, err
	}
	return policy, nil
}

func Apply(findings []rules.Finding, policy Policy, now time.Time) []rules.Finding {
	if len(policy.Suppressions) == 0 {
		return findings
	}
	return applySuppressions(findings, policy.Suppressions, now)
}

func Evaluate(target mcp.ScanTarget, policy Policy) []rules.Finding {
	var findings []rules.Finding
	for _, server := range target.Servers {
		findings = append(findings, checkBlockedTools(server, policy.BlockedTools)...)
		findings = append(findings, checkRestrictedPaths(server, policy.RestrictedPaths)...)
		findings = append(findings, checkAllowedRegistries(server, policy.AllowedRegistries)...)
		findings = append(findings, checkAllowedPackageRegistries(server, policy.AllowedRegistries)...)
		if policy.Require.AuthForHTTP {
			findings = append(findings, checkAuthForHTTP(server)...)
		}
		if policy.Require.PinnedPackages {
			findings = append(findings, checkPinnedPackages(server)...)
		}
		if policy.Require.ToolSideEffectLabels {
			findings = append(findings, checkSideEffectLabels(server)...)
		}
		if policy.Require.NoHardcodedSecrets {
			findings = append(findings, checkHardcodedSecrets(server)...)
		}
	}
	return findings
}

func checkAllowedPackageRegistries(server mcp.Server, allowed []string) []rules.Finding {
	if len(allowed) == 0 {
		return nil
	}
	var findings []rules.Finding
	for _, ref := range server.PackageRefs {
		if ref.Registry == "" {
			continue
		}
		allowedRegistry := false
		for _, candidate := range allowed {
			if strings.EqualFold(ref.Registry, candidate) {
				allowedRegistry = true
				break
			}
		}
		if !allowedRegistry {
			findings = append(findings, policyFinding("POL008", "Package registry not allowed by policy", "Policy restricts package references to approved registries.", rules.SeverityHigh, "policy", server, server.Name, ref.Type+":"+ref.Name, "Use a package from an allowed registry or update policy with an approved exception."))
		}
	}
	return findings
}

func checkAllowedRegistries(server mcp.Server, allowed []string) []rules.Finding {
	if len(allowed) == 0 || server.Image == "" {
		return nil
	}
	registry := dockerRegistry(server.Image)
	for _, allowedRegistry := range allowed {
		if strings.EqualFold(registry, allowedRegistry) {
			return nil
		}
	}
	return []rules.Finding{policyFinding("POL007", "Container registry not allowed by policy", "Policy restricts container images to approved registries.", rules.SeverityHigh, "policy", server, server.Name, server.Image, "Use an image from an allowed registry or update policy with an approved exception.")}
}

func applySuppressions(findings []rules.Finding, suppressions []Suppression, now time.Time) []rules.Finding {
	out := make([]rules.Finding, 0, len(findings))
	for _, finding := range findings {
		if isSuppressed(finding, suppressions, now) {
			continue
		}
		out = append(out, finding)
	}
	return out
}

func isSuppressed(finding rules.Finding, suppressions []Suppression, now time.Time) bool {
	for _, suppression := range suppressions {
		if isBlankSuppression(suppression) {
			continue
		}
		if suppression.ID != "" && suppression.ID != finding.ID {
			continue
		}
		if suppression.Target != "" && suppression.Target != finding.Target && !strings.Contains(finding.Target, suppression.Target) {
			continue
		}
		if suppression.Expires != "" {
			expires, err := time.Parse("2006-01-02", suppression.Expires)
			if err != nil || now.After(expires.Add(24*time.Hour-time.Nanosecond)) {
				continue
			}
		}
		return true
	}
	return false
}

func validateSuppressions(suppressions []Suppression) error {
	for i, suppression := range suppressions {
		if isBlankSuppression(suppression) {
			return fmt.Errorf("suppression %d must set id or target", i)
		}
	}
	return nil
}

func isBlankSuppression(suppression Suppression) bool {
	return strings.TrimSpace(suppression.ID) == "" && strings.TrimSpace(suppression.Target) == ""
}

func checkBlockedTools(server mcp.Server, blocked []string) []rules.Finding {
	var findings []rules.Finding
	for _, tool := range server.Tools {
		for _, blockedTool := range blocked {
			if strings.EqualFold(tool.Name, blockedTool) {
				findings = append(findings, policyFinding("POL001", "Blocked tool exposed", "Policy blocks this tool name.", rules.SeverityHigh, "policy", server, server.Name+"."+tool.Name, tool.Name, "Remove the blocked tool or document an expiring suppression."))
			}
		}
	}
	return findings
}

func checkRestrictedPaths(server mcp.Server, restricted []string) []rules.Finding {
	var findings []rules.Finding
	haystack := strings.ToLower(strings.Join(append(append([]string{}, server.Args...), envValues(server.Env)...), " "))
	for _, path := range restricted {
		if path != "" && strings.Contains(haystack, strings.ToLower(path)) {
			findings = append(findings, policyFinding("POL002", "Restricted path exposed", "Policy restricts this filesystem path.", rules.SeverityHigh, "policy", server, server.Name, path, "Remove the restricted path from server configuration or narrow access to an approved directory."))
		}
	}
	return findings
}

func checkAuthForHTTP(server mcp.Server) []rules.Finding {
	if (server.Transport == "http" || strings.HasPrefix(server.URL, "http://") || strings.HasPrefix(server.URL, "https://")) && server.Auth.Type == "" {
		return []rules.Finding{policyFinding("POL003", "HTTP auth required by policy", "Policy requires authentication metadata for HTTP MCP servers.", rules.SeverityHigh, "policy", server, server.Name, server.URL, "Declare and enforce authentication for HTTP MCP servers.")}
	}
	return nil
}

func checkPinnedPackages(server mcp.Server) []rules.Finding {
	if server.Command != "npx" {
		return nil
	}
	for _, arg := range server.Args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if strings.Contains(arg, "@") && !strings.HasPrefix(arg, "@") {
			return nil
		}
		break
	}
	return []rules.Finding{policyFinding("POL004", "Pinned package required by policy", "Policy requires package invocations to be pinned.", rules.SeverityHigh, "policy", server, server.Name, "npx "+strings.Join(server.Args, " "), "Pin package versions before using package runners in MCP configs.")}
}

func checkSideEffectLabels(server mcp.Server) []rules.Finding {
	var findings []rules.Finding
	sideEffectTerms := []string{"delete", "write", "send", "execute", "run", "update", "insert", "drop", "create", "payment", "deploy"}
	for _, tool := range server.Tools {
		text := strings.ToLower(tool.Name + " " + tool.Description)
		if containsAny(text, sideEffectTerms) && !containsAny(text, []string{"side effect", "requires approval", "destructive", "writes", "modifies"}) {
			findings = append(findings, policyFinding("POL005", "Tool side-effect label required by policy", "Policy requires side-effect warnings for tools that appear to modify state.", rules.SeverityMedium, "policy", server, server.Name+"."+tool.Name, tool.Name+": "+tool.Description, "Add clear side-effect and approval language to tool metadata."))
		}
	}
	return findings
}

func checkHardcodedSecrets(server mcp.Server) []rules.Finding {
	var findings []rules.Finding
	for key, value := range server.Env {
		if (util.LooksSensitiveName(key) || util.LooksSensitiveValue(value)) && !isEnvReference(value) {
			findings = append(findings, policyFinding("POL006", "Hardcoded secret blocked by policy", "Policy forbids hardcoded secrets in MCP configuration.", rules.SeverityHigh, "policy", server, server.Name, key+"="+util.Redact(value), "Move secrets to environment references or a secret manager."))
		}
	}
	return findings
}

func policyFinding(id, title, description string, severity rules.Severity, category string, server mcp.Server, target, snippet, remediation string) rules.Finding {
	return rules.Finding{
		ID:          id,
		Title:       title,
		Description: description,
		Severity:    severity,
		Category:    category,
		Target:      target,
		Evidence:    []rules.Evidence{{Path: server.SourcePath, Snippet: snippet, Redacted: strings.Contains(snippet, "[REDACTED]")}},
		Remediation: remediation,
		Metadata: map[string]string{
			"server":    server.Name,
			"transport": server.Transport,
		},
	}
}

func envValues(values map[string]string) []string {
	out := make([]string, 0, len(values))
	for key, value := range values {
		out = append(out, key+"="+value)
	}
	return out
}

func containsAny(value string, terms []string) bool {
	for _, term := range terms {
		if strings.Contains(value, term) {
			return true
		}
	}
	return false
}

func isEnvReference(value string) bool {
	trimmed := strings.TrimSpace(value)
	return strings.HasPrefix(trimmed, "$") || strings.HasPrefix(trimmed, "${")
}

func dockerRegistry(image string) string {
	first := strings.Split(image, "/")[0]
	if strings.Contains(first, ".") || strings.Contains(first, ":") || first == "localhost" {
		return first
	}
	return "docker.io"
}
