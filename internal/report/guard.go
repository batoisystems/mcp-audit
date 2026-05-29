package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/batoisystems/mcp-audit/internal/app"
	"github.com/batoisystems/mcp-audit/internal/rules"
)

type GuardExport struct {
	SchemaVersion string          `json:"schema_version"`
	Tool          GuardTool       `json:"tool"`
	GeneratedAt   string          `json:"generated_at"`
	Asset         GuardAsset      `json:"asset"`
	Summary       Summary         `json:"summary"`
	Evidence      []GuardEvidence `json:"evidence"`
}

type GuardTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type GuardAsset struct {
	Type        string   `json:"type"`
	Target      string   `json:"target"`
	ConfigFiles []string `json:"config_files"`
	Servers     []string `json:"servers"`
}

type GuardEvidence struct {
	ControlID   string            `json:"control_id"`
	Title       string            `json:"title"`
	Severity    rules.Severity    `json:"severity"`
	Category    string            `json:"category"`
	Target      string            `json:"target"`
	Status      string            `json:"status"`
	Description string            `json:"description"`
	Remediation string            `json:"remediation"`
	Evidence    []rules.Evidence  `json:"evidence"`
	References  []string          `json:"references,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

func WriteGuard(result Result, out io.Writer) error {
	export := GuardExport{
		SchemaVersion: "batoi.guard.mcp-audit.v1",
		Tool:          GuardTool{Name: app.Name, Version: app.Version},
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Asset: GuardAsset{
			Type:        "mcp-audit-target",
			Target:      result.Target.Path,
			ConfigFiles: result.Target.Files,
		},
		Summary: result.Summary,
	}
	for _, server := range result.Target.Servers {
		export.Asset.Servers = append(export.Asset.Servers, server.Name)
	}
	for _, finding := range sortedFindings(result.Findings) {
		export.Evidence = append(export.Evidence, GuardEvidence{
			ControlID:   finding.ID,
			Title:       finding.Title,
			Severity:    finding.Severity,
			Category:    finding.Category,
			Target:      finding.Target,
			Status:      "open",
			Description: finding.Description,
			Remediation: finding.Remediation,
			Evidence:    finding.Evidence,
			References:  finding.References,
			Metadata:    finding.Metadata,
		})
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(export)
}
