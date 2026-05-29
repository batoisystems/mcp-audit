# Architecture

`mcp-audit` is a small Go CLI with four core stages:

1. Detect MCP configuration files.
2. Normalize discovered servers into a common model.
3. Run built-in, YAML, policy, and baseline logic against the model.
4. Render Markdown, JSON, or SARIF reports.

HTTP probing is discovery-only and performs MCP initialization before tool inventory requests. Stdio probing is also discovery-only, but requires `--allow-command-execution`, uses a timeout, avoids shell wrapping, and sends only initialization and tool inventory requests.
