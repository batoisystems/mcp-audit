# VS Code Extension Prototype

The prototype extension lives in `vscode-extension/`.

It contributes one command:

```text
mcp-audit: Scan Workspace
```

Settings:

- `mcpAudit.executablePath`: path to the `mcp-audit` binary
- `mcpAudit.failOn`: severity threshold

The command runs the CLI against the first workspace folder and opens a Markdown report in a temporary editor tab.
