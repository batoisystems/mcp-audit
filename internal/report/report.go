package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/batoisystems/mcp-audit/internal/mcp"
	"github.com/batoisystems/mcp-audit/internal/rules"
	"github.com/batoisystems/mcp-audit/internal/util"
)

type Result struct {
	SchemaVersion string          `json:"schema_version,omitempty"`
	Target        mcp.ScanTarget  `json:"target"`
	Findings      []rules.Finding `json:"findings"`
	Summary       Summary         `json:"summary"`
	ToolCount     int             `json:"tool_count"`
	Resources     int             `json:"resource_count"`
	Prompts       int             `json:"prompt_count"`
}

type Summary struct {
	Score      int                    `json:"score"`
	RiskBand   string                 `json:"risk_band"`
	BySeverity map[rules.Severity]int `json:"by_severity"`
}

func NewResult(target mcp.ScanTarget, findings []rules.Finding) Result {
	target = redactTarget(target)
	score := 0
	bySeverity := map[rules.Severity]int{}
	toolCount, resourceCount, promptCount := 0, 0, 0
	for _, finding := range findings {
		score += rules.SeverityWeight(finding.Severity)
		bySeverity[finding.Severity]++
	}
	if score > 100 {
		score = 100
	}
	for _, server := range target.Servers {
		toolCount += len(server.Tools)
		resourceCount += len(server.Resources)
		promptCount += len(server.Prompts)
	}
	return Result{
		SchemaVersion: "mcp-audit.report.v1",
		Target:        target,
		Findings:      findings,
		Summary:       Summary{Score: score, RiskBand: riskBand(score), BySeverity: bySeverity},
		ToolCount:     toolCount,
		Resources:     resourceCount,
		Prompts:       promptCount,
	}
}

func redactTarget(target mcp.ScanTarget) mcp.ScanTarget {
	target.Servers = append([]mcp.Server(nil), target.Servers...)
	for i := range target.Servers {
		if len(target.Servers[i].Env) == 0 {
			continue
		}
		env := make(map[string]string, len(target.Servers[i].Env))
		for key, value := range target.Servers[i].Env {
			if util.LooksSensitiveValue(value) || util.LooksSensitiveName(key) && !isEnvReference(value) {
				env[key] = util.Redact(value)
				continue
			}
			env[key] = value
		}
		target.Servers[i].Env = env
	}
	return target
}

func isEnvReference(value string) bool {
	trimmed := strings.TrimSpace(value)
	return strings.HasPrefix(trimmed, "$") || strings.HasPrefix(trimmed, "${")
}

func Write(format string, result Result, out io.Writer) error {
	switch strings.ToLower(format) {
	case "", "markdown", "md":
		return WriteMarkdown(result, out)
	case "json":
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(result)
	case "sarif":
		return WriteSARIF(result, out)
	case "guard", "batoi-guard":
		return WriteGuard(result, out)
	default:
		return fmt.Errorf("unsupported report format %q", format)
	}
}

func WriteMarkdown(result Result, out io.Writer) error {
	_, err := fmt.Fprintf(out, "# mcp-audit Report\n\n## Executive Summary\n\nTarget: `%s`\n\nRisk score: **%d/100** (%s)\n\nFindings: **%d** across **%d** server(s).\n\n", result.Target.Path, result.Summary.Score, result.Summary.RiskBand, len(result.Findings), len(result.Target.Servers))
	if err != nil {
		return err
	}
	fmt.Fprint(out, "## Scan Target\n\n")
	fmt.Fprintf(out, "- Path: `%s`\n", result.Target.Path)
	fmt.Fprintf(out, "- Config files: %d\n", len(result.Target.Files))
	fmt.Fprintf(out, "- Servers: %d\n", len(result.Target.Servers))
	for _, file := range result.Target.Files {
		fmt.Fprintf(out, "- File: `%s`\n", file)
	}
	fmt.Fprintln(out)
	fmt.Fprint(out, "## Findings by Severity\n\n")
	for _, severity := range []rules.Severity{rules.SeverityCritical, rules.SeverityHigh, rules.SeverityMedium, rules.SeverityLow, rules.SeverityInfo} {
		fmt.Fprintf(out, "- %s: %d\n", severity, result.Summary.BySeverity[severity])
	}
	fmt.Fprint(out, "\n## Tool Inventory\n\n")
	for _, server := range result.Target.Servers {
		if len(server.Tools) == 0 {
			continue
		}
		fmt.Fprintf(out, "### %s\n\n", server.Name)
		for _, tool := range server.Tools {
			fmt.Fprintf(out, "- `%s` - %s\n", tool.Name, tool.Description)
		}
		fmt.Fprintln(out)
	}
	fmt.Fprint(out, "## Resource Inventory\n\n")
	hasResources := false
	for _, server := range result.Target.Servers {
		for _, resource := range server.Resources {
			hasResources = true
			fmt.Fprintf(out, "- `%s`: `%s` %s\n", server.Name, valueOr(resource.URI, resource.Name), resource.Description)
		}
	}
	if !hasResources {
		fmt.Fprintln(out, "No resources declared.")
	}
	fmt.Fprint(out, "\n## Prompt Inventory\n\n")
	hasPrompts := false
	for _, server := range result.Target.Servers {
		for _, prompt := range server.Prompts {
			hasPrompts = true
			fmt.Fprintf(out, "- `%s`: `%s` %s\n", server.Name, prompt.Name, prompt.Description)
		}
	}
	if !hasPrompts {
		fmt.Fprintln(out, "No prompts declared.")
	}
	fmt.Fprint(out, "\n## Auth and Transport Review\n\n")
	for _, server := range result.Target.Servers {
		auth := server.Auth.Type
		if auth == "" {
			auth = "not declared"
		}
		fmt.Fprintf(out, "- `%s`: transport `%s`, auth `%s`\n", server.Name, valueOr(server.Transport, "unknown"), auth)
	}
	fmt.Fprint(out, "\n## Prompt Injection Surface\n\n")
	writeCategorySummary(out, result.Findings, "prompt-injection")
	fmt.Fprint(out, "\n## Data Exfiltration Paths\n\n")
	writeCategorySummary(out, result.Findings, "data-exfiltration")
	fmt.Fprint(out, "\n## Supply Chain Notes\n\n")
	writeCategorySummary(out, result.Findings, "supply-chain")
	fmt.Fprint(out, "\n## Remediation Checklist\n\n")
	seen := map[string]bool{}
	for _, finding := range result.Findings {
		if finding.Remediation == "" || seen[finding.Remediation] {
			continue
		}
		seen[finding.Remediation] = true
		fmt.Fprintf(out, "- [ ] %s\n", finding.Remediation)
	}
	fmt.Fprint(out, "\n## Appendix: Raw Findings\n\n")
	for _, finding := range sortedFindings(result.Findings) {
		fmt.Fprintf(out, "### %s %s\n\nSeverity: **%s**  \nTarget: `%s`  \nCategory: `%s`\n\n%s\n\nRemediation: %s\n\n", finding.ID, finding.Title, finding.Severity, finding.Target, finding.Category, finding.Description, finding.Remediation)
		for _, evidence := range finding.Evidence {
			fmt.Fprintf(out, "- Evidence: `%s`", evidence.Path)
			if evidence.Snippet != "" {
				fmt.Fprintf(out, " - `%s`", evidence.Snippet)
			}
			if evidence.Redacted {
				fmt.Fprint(out, " (redacted)")
			}
			fmt.Fprintln(out)
		}
		fmt.Fprintln(out)
	}
	return nil
}

func writeCategorySummary(out io.Writer, findings []rules.Finding, category string) {
	count := 0
	for _, finding := range sortedFindings(findings) {
		if finding.Category == category {
			count++
			fmt.Fprintf(out, "- `%s` %s on `%s`\n", finding.ID, finding.Title, finding.Target)
		}
	}
	if count == 0 {
		fmt.Fprintf(out, "No %s findings.\n", strings.ReplaceAll(category, "-", " "))
	}
}

func WriteSARIF(result Result, out io.Writer) error {
	type sarifResult struct {
		RuleID  string `json:"ruleId"`
		Level   string `json:"level"`
		Message struct {
			Text string `json:"text"`
		} `json:"message"`
		Locations []struct {
			PhysicalLocation struct {
				ArtifactLocation struct {
					URI string `json:"uri"`
				} `json:"artifactLocation"`
				Region struct {
					StartLine int `json:"startLine,omitempty"`
				} `json:"region,omitempty"`
			} `json:"physicalLocation"`
		} `json:"locations,omitempty"`
	}
	type sarifRule struct {
		ID               string `json:"id"`
		Name             string `json:"name"`
		ShortDescription struct {
			Text string `json:"text"`
		} `json:"shortDescription"`
		Help struct {
			Text string `json:"text"`
		} `json:"help"`
	}
	ruleMap := map[string]sarifRule{}
	var results []sarifResult
	for _, finding := range result.Findings {
		rule := ruleMap[finding.ID]
		rule.ID = finding.ID
		rule.Name = finding.Title
		rule.ShortDescription.Text = finding.Title
		rule.Help.Text = finding.Remediation
		ruleMap[finding.ID] = rule
		var item sarifResult
		item.RuleID = finding.ID
		item.Level = sarifLevel(finding.Severity)
		item.Message.Text = finding.Title + ": " + finding.Description
		for _, evidence := range finding.Evidence {
			var location struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine,omitempty"`
					} `json:"region,omitempty"`
				} `json:"physicalLocation"`
			}
			location.PhysicalLocation.ArtifactLocation.URI = evidence.Path
			location.PhysicalLocation.Region.StartLine = evidence.Line
			item.Locations = append(item.Locations, location)
		}
		results = append(results, item)
	}
	var sarifRules []sarifRule
	for _, rule := range ruleMap {
		sarifRules = append(sarifRules, rule)
	}
	sort.Slice(sarifRules, func(i, j int) bool { return sarifRules[i].ID < sarifRules[j].ID })
	payload := map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "mcp-audit", "informationUri": "https://github.com/batoisystems/mcp-audit", "rules": sarifRules}},
			"results": results,
		}},
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(payload)
}

func sortedFindings(findings []rules.Finding) []rules.Finding {
	out := append([]rules.Finding(nil), findings...)
	sort.Slice(out, func(i, j int) bool {
		if rules.SeverityRank(out[i].Severity) == rules.SeverityRank(out[j].Severity) {
			return out[i].ID < out[j].ID
		}
		return rules.SeverityRank(out[i].Severity) > rules.SeverityRank(out[j].Severity)
	})
	return out
}

func sarifLevel(severity rules.Severity) string {
	switch severity {
	case rules.SeverityCritical, rules.SeverityHigh:
		return "error"
	case rules.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func riskBand(score int) string {
	switch {
	case score >= 80:
		return "Critical"
	case score >= 50:
		return "High"
	case score >= 20:
		return "Moderate"
	default:
		return "Low"
	}
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
