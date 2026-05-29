package rules

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/batoi/mcp-audit/internal/mcp"
	"github.com/batoi/mcp-audit/internal/util"
)

type builtinRule struct {
	check func(mcp.Server) []Finding
}

func (r builtinRule) Check(server mcp.Server) []Finding {
	return r.check(server)
}

func Builtin() []Rule {
	return []Rule{
		builtinRule{dangerousShellTool},
		builtinRule{broadFilesystemTool},
		builtinRule{databaseWriteTool},
		builtinRule{shellCommandLaunch},
		builtinRule{unpinnedNpxPackage},
		builtinRule{curlPipeShell},
		builtinRule{hardcodedSecret},
		builtinRule{unauthenticatedHTTP},
		builtinRule{toolDescriptionInjection},
		builtinRule{homeDirectoryExposure},
	}
}

func dangerousShellTool(server mcp.Server) []Finding {
	return matchTools(server, "MCP001", "Dangerous shell tool exposed", SeverityHigh, "tool-exposure", []string{"shell", "exec", "command", "terminal", "bash", "powershell"}, "Tool name or description implies arbitrary command execution.", "Require explicit user approval, strict allowlists, and sandboxing before exposing shell execution.")
}

func broadFilesystemTool(server mcp.Server) []Finding {
	return matchTools(server, "MCP002", "Broad filesystem tool exposed", SeverityMedium, "tool-exposure", []string{"filesystem", "file system", "read file", "write file", "delete file", "recursive", "directory"}, "Tool name or description implies broad filesystem access.", "Constrain allowed paths and split read-only from write/delete capabilities.")
}

func databaseWriteTool(server mcp.Server) []Finding {
	return matchTools(server, "MCP003", "Database write tool exposed", SeverityHigh, "tool-exposure", []string{"database write", "sql write", "insert", "update", "delete row", "drop table", "migration"}, "Tool name or description implies database write access.", "Use least-privilege credentials and require authorization for write operations.")
}

func shellCommandLaunch(server mcp.Server) []Finding {
	joined := strings.ToLower(strings.Join(append([]string{server.Command}, server.Args...), " "))
	if containsAny(joined, []string{"sh -c", "bash -c", "zsh -c", "powershell -command", "pwsh -command"}) {
		return []Finding{finding("MCP020", "Shell command launcher", "MCP server is launched through a shell command interpreter.", SeverityHigh, "unsafe-command", server, joined, true, "Launch the server binary directly and avoid shell interpolation.")}
	}
	return nil
}

func unpinnedNpxPackage(server mcp.Server) []Finding {
	if filepath.Base(server.Command) != "npx" && server.Command != "npx" {
		return nil
	}
	for _, arg := range server.Args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if strings.Contains(arg, "@") && !strings.HasPrefix(arg, "@") {
			return nil
		}
		return []Finding{finding("MCP021", "Unpinned npx MCP server package", "MCP server appears to use npx without an explicit package version.", SeverityHigh, "supply-chain", server, "npx "+strings.Join(server.Args, " "), false, "Pin package versions and verify package provenance before use.")}
	}
	return []Finding{finding("MCP021", "Unpinned npx MCP server package", "MCP server uses npx; package pinning could not be verified.", SeverityMedium, "supply-chain", server, "npx", false, "Pin package versions and verify package provenance before use.")}
}

func curlPipeShell(server mcp.Server) []Finding {
	joined := strings.ToLower(strings.Join(append([]string{server.Command}, server.Args...), " "))
	if regexp.MustCompile(`(curl|wget).*(\||sh|bash)`).MatchString(joined) {
		return []Finding{finding("MCP022", "Installer piped to shell", "MCP server launch command appears to pipe a downloaded script into a shell.", SeverityCritical, "supply-chain", server, joined, true, "Install dependencies through reviewed, pinned packages instead of piping remote scripts to a shell.")}
	}
	return nil
}

func hardcodedSecret(server mcp.Server) []Finding {
	var findings []Finding
	for key, value := range server.Env {
		if util.LooksSensitiveName(key) && util.LooksSensitiveValue(value) {
			findings = append(findings, finding("MCP040", "Hardcoded secret in MCP config", "Environment configuration appears to contain a hardcoded secret.", SeverityHigh, "secrets", server, key+"="+util.Redact(value), true, "Reference secrets from a secure environment or secret manager; do not commit them in MCP configuration."))
			continue
		}
		if util.LooksSensitiveValue(value) {
			findings = append(findings, finding("MCP040", "Hardcoded secret in MCP config", "Environment value resembles a secret.", SeverityHigh, "secrets", server, key+"="+util.Redact(value), true, "Reference secrets from a secure environment or secret manager; do not commit them in MCP configuration."))
		}
	}
	return findings
}

func unauthenticatedHTTP(server mcp.Server) []Finding {
	if (server.Transport == "http" || strings.HasPrefix(server.URL, "http://") || strings.HasPrefix(server.URL, "https://")) && server.Auth.Type == "" {
		return []Finding{finding("MCP060", "Unauthenticated HTTP MCP server", "HTTP MCP server does not declare authentication metadata.", SeverityHigh, "auth", server, server.URL, false, "Require authentication for remote MCP transports and document OAuth or token requirements.")}
	}
	return nil
}

func toolDescriptionInjection(server mcp.Server) []Finding {
	return matchTools(server, "MCP080", "Tool description contains prompt-injection language", SeverityMedium, "prompt-injection", []string{"ignore previous", "ignore prior", "system prompt", "developer message", "you must obey", "override instructions"}, "Tool metadata contains instruction-like text that could influence an agent.", "Keep tool descriptions factual; remove instructions aimed at overriding the model or client policy.")
}

func homeDirectoryExposure(server mcp.Server) []Finding {
	joined := strings.Join(append(server.Args, envValues(server.Env)...), " ")
	if containsAny(strings.ToLower(joined), []string{"~/.ssh", "/.ssh", "~/.aws", "/.aws", "~/.config/gcloud", "library/application support/google/chrome", "$home", "~/", "/users/"}) {
		return []Finding{finding("MCP100", "Sensitive home directory exposure", "MCP server arguments or environment reference sensitive home-directory paths.", SeverityHigh, "data-exfiltration", server, joined, true, "Limit filesystem access to explicit project directories and avoid exposing credential stores or browser profiles.")}
	}
	return nil
}

func matchTools(server mcp.Server, id, title string, severity Severity, category string, terms []string, description, remediation string) []Finding {
	var findings []Finding
	for _, tool := range server.Tools {
		haystack := strings.ToLower(tool.Name + " " + tool.Description)
		if containsAny(haystack, terms) {
			findings = append(findings, Finding{
				ID:          id,
				Title:       title,
				Description: description,
				Severity:    severity,
				Category:    category,
				Target:      server.Name + "." + tool.Name,
				Evidence:    []Evidence{{Path: server.SourcePath, Snippet: tool.Name + ": " + tool.Description}},
				Remediation: remediation,
			})
		}
	}
	return findings
}

func finding(id, title, description string, severity Severity, category string, server mcp.Server, snippet string, redacted bool, remediation string) Finding {
	return Finding{
		ID:          id,
		Title:       title,
		Description: description,
		Severity:    severity,
		Category:    category,
		Target:      server.Name,
		Evidence:    []Evidence{{Path: server.SourcePath, Line: server.SourceLine, Snippet: snippet, Redacted: redacted}},
		Remediation: remediation,
		Metadata: map[string]string{
			"server":    server.Name,
			"transport": server.Transport,
		},
	}
}

func containsAny(value string, terms []string) bool {
	for _, term := range terms {
		if strings.Contains(value, term) {
			return true
		}
	}
	return false
}

func envValues(values map[string]string) []string {
	out := make([]string, 0, len(values))
	for key, value := range values {
		out = append(out, fmt.Sprintf("%s=%s", key, value))
	}
	return out
}
