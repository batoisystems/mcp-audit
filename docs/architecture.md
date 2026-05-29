# Architecture

`mcp-audit` is a small Go CLI with four core stages:

1. Detect MCP configuration files.
2. Normalize discovered servers into a common model.
3. Run security rules against the model.
4. Render Markdown, JSON, or SARIF reports.

The MVP uses built-in Go rules. YAML rule loading, policy files, and runtime probing are planned for later releases.
