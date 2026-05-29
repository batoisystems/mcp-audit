# VS Code Extension

The VS Code extension lives in `vscode-extension/` and is published as `batoisystems.mcp-audit-vscode`.

It contributes one command:

```text
mcp-audit: Scan Workspace
```

Settings:

- `mcpAudit.executablePath`: path to the `mcp-audit` binary
- `mcpAudit.failOn`: severity threshold

The command runs the CLI against the first workspace folder, opens a Markdown report in a temporary editor tab, and publishes findings to the VS Code Problems panel.

Marketplace install command:

```bash
ext install batoisystems.mcp-audit-vscode
```
