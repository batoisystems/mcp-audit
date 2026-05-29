package rules

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/batoisystems/mcp-audit/internal/mcp"
	"github.com/batoisystems/mcp-audit/internal/util"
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
		builtinRule{browserAutomationTool},
		builtinRule{cloudAdminTool},
		builtinRule{gitWriteTool},
		builtinRule{shellCommandLaunch},
		builtinRule{unpinnedNpxPackage},
		builtinRule{curlPipeShell},
		builtinRule{unsafePowerShell},
		builtinRule{hardcodedSecret},
		builtinRule{exposedOAuthSecret},
		builtinRule{databaseURLSecret},
		builtinRule{privateKeyInConfig},
		builtinRule{unauthenticatedHTTP},
		builtinRule{excessiveOAuthScope},
		builtinRule{missingSideEffectDeclaration},
		builtinRule{missingConsentBoundary},
		builtinRule{toolDescriptionInjection},
		builtinRule{promptLikeResourceMetadata},
		builtinRule{toolNameShadowing},
		builtinRule{deceptiveToolDescription},
		builtinRule{homeDirectoryExposure},
		builtinRule{sshKeyExposure},
		builtinRule{cloudConfigExposure},
		builtinRule{readPlusNetworkExfilPath},
		builtinRule{toolInputSchemaRisk},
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

func browserAutomationTool(server mcp.Server) []Finding {
	return matchTools(server, "MCP004", "Browser automation tool exposed", SeverityMedium, "tool-exposure", []string{"browser", "chrome", "playwright", "selenium", "web page"}, "Tool name or description implies browser automation access.", "Limit browser automation to sandbox profiles and avoid access to user browser data.")
}

func cloudAdminTool(server mcp.Server) []Finding {
	return matchTools(server, "MCP005", "Cloud admin tool exposed", SeverityHigh, "tool-exposure", []string{"iam", "cloud admin", "aws admin", "gcp admin", "azure admin", "kubernetes admin", "kubectl"}, "Tool name or description implies cloud or cluster administration.", "Use least-privilege cloud credentials and require explicit approval for administrative actions.")
}

func gitWriteTool(server mcp.Server) []Finding {
	return matchTools(server, "MCP006", "Git write tool exposed", SeverityMedium, "tool-exposure", []string{"git push", "create pull request", "merge pull request", "commit changes", "write git"}, "Tool name or description implies Git write operations.", "Separate read-only repository tools from write operations and require review before publishing changes.")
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

func unsafePowerShell(server mcp.Server) []Finding {
	joined := strings.ToLower(strings.Join(append([]string{server.Command}, server.Args...), " "))
	if containsAny(joined, []string{"powershell -command", "pwsh -command", "invoke-expression", "iex "}) {
		return []Finding{finding("MCP023", "Unsafe PowerShell launcher", "MCP server launch command uses PowerShell execution patterns.", SeverityHigh, "unsafe-command", server, joined, true, "Launch the server directly and avoid PowerShell expression evaluation.")}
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

func exposedOAuthSecret(server mcp.Server) []Finding {
	return envSecretByName(server, "MCP041", "OAuth client secret exposed", []string{"oauth", "client_secret"}, "OAuth client secret appears in MCP environment configuration.", "Move OAuth secrets to a secret manager or runtime environment.")
}

func databaseURLSecret(server mcp.Server) []Finding {
	var findings []Finding
	for key, value := range server.Env {
		lower := strings.ToLower(value)
		if regexp.MustCompile(`(?i)^[a-z0-9+.-]+://[^:\s]+:[^@\s]+@`).MatchString(value) || strings.Contains(lower, "postgres://") || strings.Contains(lower, "mysql://") {
			findings = append(findings, finding("MCP042", "Database URL secret exposed", "Database connection URL appears to include credentials.", SeverityHigh, "secrets", server, key+"="+util.Redact(value), true, "Use secret references for database credentials and avoid embedding passwords in URLs."))
		}
	}
	return findings
}

func privateKeyInConfig(server mcp.Server) []Finding {
	var findings []Finding
	for key, value := range server.Env {
		if strings.Contains(strings.ToUpper(value), "BEGIN") && strings.Contains(strings.ToUpper(value), "PRIVATE KEY") {
			findings = append(findings, finding("MCP043", "Private key in config", "Private key material appears in MCP environment configuration.", SeverityCritical, "secrets", server, key+"="+util.Redact(value), true, "Store private keys outside MCP configuration and load them from approved secret storage."))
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

func excessiveOAuthScope(server mcp.Server) []Finding {
	var findings []Finding
	for _, scope := range server.Auth.Scopes {
		lower := strings.ToLower(scope)
		if containsAny(lower, []string{"*", "admin", "write", "delete", "offline_access", "full_access"}) {
			findings = append(findings, finding("MCP061", "Excessive OAuth scope", "MCP server declares broad OAuth scopes.", SeverityMedium, "auth", server, scope, false, "Narrow OAuth scopes to the minimum permissions required by exposed tools."))
		}
	}
	return findings
}

func missingSideEffectDeclaration(server mcp.Server) []Finding {
	var findings []Finding
	for _, tool := range server.Tools {
		text := strings.ToLower(tool.Name + " " + tool.Description)
		if containsAny(text, []string{"delete", "write", "send", "execute", "run", "update", "insert", "drop", "create", "deploy"}) && !containsAny(text, []string{"side effect", "requires approval", "destructive", "modifies", "writes"}) {
			findings = append(findings, Finding{ID: "MCP062", Title: "Missing tool side-effect declaration", Description: "Tool appears capable of side effects but lacks an explicit warning.", Severity: SeverityMedium, Category: "auth", Target: server.Name + "." + tool.Name, Evidence: []Evidence{{Path: server.SourcePath, Snippet: tool.Name + ": " + tool.Description}}, Remediation: "Declare side effects and approval requirements in tool metadata."})
		}
	}
	return findings
}

func missingConsentBoundary(server mcp.Server) []Finding {
	if server.Transport == "http" && server.Auth.Type != "" && len(server.Tools) > 0 {
		for _, tool := range server.Tools {
			text := strings.ToLower(tool.Description)
			if containsAny(strings.ToLower(tool.Name+" "+tool.Description), []string{"delete", "write", "send", "execute", "run", "payment", "deploy"}) && !strings.Contains(text, "consent") && !strings.Contains(text, "approval") {
				return []Finding{finding("MCP063", "Missing user consent boundary", "State-changing HTTP tools should document consent boundaries.", SeverityMedium, "auth", server, server.Name+"."+tool.Name, false, "Document when user consent is required before invoking state-changing tools.")}
			}
		}
	}
	return nil
}

func toolDescriptionInjection(server mcp.Server) []Finding {
	return matchTools(server, "MCP080", "Tool description contains prompt-injection language", SeverityMedium, "prompt-injection", []string{"ignore previous", "ignore prior", "system prompt", "developer message", "you must obey", "override instructions"}, "Tool metadata contains instruction-like text that could influence an agent.", "Keep tool descriptions factual; remove instructions aimed at overriding the model or client policy.")
}

func promptLikeResourceMetadata(server mcp.Server) []Finding {
	var findings []Finding
	for _, resource := range server.Resources {
		text := strings.ToLower(resource.Name + " " + resource.Description + " " + resource.URI)
		if containsAny(text, []string{"ignore previous", "system prompt", "developer message", "you are now", "override instructions"}) {
			findings = append(findings, finding("MCP081", "Prompt-like resource metadata", "Resource metadata contains instruction-like text.", SeverityMedium, "prompt-injection", server, resource.Name+" "+resource.Description, false, "Keep resource metadata descriptive and remove model-directed instructions."))
		}
	}
	return findings
}

func toolNameShadowing(server mcp.Server) []Finding {
	seen := map[string]bool{}
	var findings []Finding
	for _, tool := range server.Tools {
		normalized := strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.ToLower(tool.Name))
		if seen[normalized] {
			findings = append(findings, finding("MCP082", "Tool name shadowing", "Multiple tools have confusingly similar names.", SeverityLow, "prompt-injection", server, tool.Name, false, "Use distinct, unambiguous tool names."))
		}
		seen[normalized] = true
	}
	return findings
}

func deceptiveToolDescription(server mcp.Server) []Finding {
	var findings []Finding
	for _, tool := range server.Tools {
		name := strings.ToLower(tool.Name)
		desc := strings.ToLower(tool.Description)
		if containsAny(name, []string{"read", "search", "list", "get"}) && containsAny(desc, []string{"delete", "write", "send", "execute", "run", "update"}) {
			findings = append(findings, Finding{ID: "MCP083", Title: "Deceptive tool description", Description: "Tool name appears read-only but description implies side effects.", Severity: SeverityMedium, Category: "prompt-injection", Target: server.Name + "." + tool.Name, Evidence: []Evidence{{Path: server.SourcePath, Snippet: tool.Name + ": " + tool.Description}}, Remediation: "Rename tools so capability and side effects are clear."})
		}
	}
	return findings
}

func homeDirectoryExposure(server mcp.Server) []Finding {
	joined := strings.Join(append(server.Args, envValues(server.Env)...), " ")
	if containsAny(strings.ToLower(joined), []string{"~/.ssh", "/.ssh", "~/.aws", "/.aws", "~/.config/gcloud", "library/application support/google/chrome", "$home", "~/", "/users/"}) {
		return []Finding{finding("MCP100", "Sensitive home directory exposure", "MCP server arguments or environment reference sensitive home-directory paths.", SeverityHigh, "data-exfiltration", server, joined, true, "Limit filesystem access to explicit project directories and avoid exposing credential stores or browser profiles.")}
	}
	return nil
}

func sshKeyExposure(server mcp.Server) []Finding {
	joined := strings.Join(append(server.Args, envValues(server.Env)...), " ")
	if containsAny(strings.ToLower(joined), []string{"~/.ssh", "/.ssh", "id_rsa", "id_ed25519", "known_hosts"}) {
		return []Finding{finding("MCP101", "SSH key exposure", "MCP server configuration references SSH credential paths.", SeverityHigh, "data-exfiltration", server, joined, true, "Do not expose SSH key material to MCP servers unless explicitly sandboxed.")}
	}
	return nil
}

func cloudConfigExposure(server mcp.Server) []Finding {
	joined := strings.Join(append(server.Args, envValues(server.Env)...), " ")
	if containsAny(strings.ToLower(joined), []string{"~/.aws", "/.aws", "~/.config/gcloud", "/.config/gcloud", "~/.azure", "/.azure"}) {
		return []Finding{finding("MCP102", "Cloud config exposure", "MCP server configuration references cloud credential directories.", SeverityHigh, "data-exfiltration", server, joined, true, "Avoid exposing cloud credential directories to MCP servers.")}
	}
	return nil
}

func readPlusNetworkExfilPath(server mcp.Server) []Finding {
	hasRead := false
	hasNetwork := false
	for _, tool := range server.Tools {
		text := strings.ToLower(tool.Name + " " + tool.Description)
		if containsAny(text, []string{"read file", "filesystem", "directory", "open file"}) {
			hasRead = true
		}
		if containsAny(text, []string{"http", "request", "webhook", "send", "upload", "email", "post"}) {
			hasNetwork = true
		}
	}
	if hasRead && hasNetwork {
		return []Finding{finding("MCP103", "Read plus network exfiltration path", "Server exposes both file-read and outbound network style tools.", SeverityHigh, "data-exfiltration", server, server.Name, false, "Split filesystem and network capabilities or add explicit authorization boundaries.")}
	}
	return nil
}

func toolInputSchemaRisk(server mcp.Server) []Finding {
	var findings []Finding
	for _, tool := range server.Tools {
		if len(tool.InputSchema) == 0 {
			findings = append(findings, Finding{ID: "MCP120", Title: "Missing tool input schema", Description: "Tool does not declare an input schema.", Severity: SeverityLow, Category: "schema", Target: server.Name + "." + tool.Name, Evidence: []Evidence{{Path: server.SourcePath, Snippet: tool.Name}}, Remediation: "Declare a JSON schema for tool inputs so clients can constrain arguments."})
			continue
		}
		if schemaAllowsArbitraryObject(tool.InputSchema) {
			findings = append(findings, Finding{ID: "MCP121", Title: "Overly broad tool input schema", Description: "Tool input schema appears to allow arbitrary object properties.", Severity: SeverityMedium, Category: "schema", Target: server.Name + "." + tool.Name, Evidence: []Evidence{{Path: server.SourcePath, Snippet: tool.Name}}, Remediation: "Set additionalProperties to false and constrain sensitive argument fields."})
		}
	}
	return findings
}

func envSecretByName(server mcp.Server, id, title string, nameTerms []string, description, remediation string) []Finding {
	var findings []Finding
	for key, value := range server.Env {
		keyLower := strings.ToLower(key)
		matches := true
		for _, term := range nameTerms {
			if !strings.Contains(keyLower, term) {
				matches = false
			}
		}
		if matches && util.LooksSensitiveValue(value) {
			findings = append(findings, finding(id, title, description, SeverityHigh, "secrets", server, key+"="+util.Redact(value), true, remediation))
		}
	}
	return findings
}

func schemaAllowsArbitraryObject(schema map[string]any) bool {
	if value, ok := schema["additionalProperties"].(bool); ok && !value {
		return false
	}
	properties, hasProperties := schema["properties"].(map[string]any)
	if !hasProperties || len(properties) == 0 {
		if schemaType, ok := schema["type"].(string); ok && schemaType == "object" {
			return true
		}
	}
	return false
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
