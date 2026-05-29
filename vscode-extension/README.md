# mcp-audit VS Code Extension Prototype

This prototype adds the `mcp-audit: Scan Workspace` command.

It expects the `mcp-audit` CLI to be available on `PATH`, or configured with:

```json
{
  "mcpAudit.executablePath": "/path/to/mcp-audit"
}
```

The command runs:

```bash
mcp-audit scan --path <workspace> --format markdown --fail-on <setting>
```

The Markdown report opens in a temporary editor tab.

## Package Locally

```bash
npx @vscode/vsce package --out dist/mcp-audit-vscode.vsix
```

Before Marketplace publishing, confirm the `publisher` field matches the real Visual Studio Marketplace publisher ID.
