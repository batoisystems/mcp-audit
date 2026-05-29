# mcp-audit VS Code Extension

Run `mcp-audit` scans from Visual Studio Code.

The extension adds the `mcp-audit: Scan Workspace` command.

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

Findings are also published to the VS Code Problems panel when file evidence is available.

## Install

Install from the Visual Studio Marketplace:

```bash
ext install batoisystems.mcp-audit-vscode
```

## Package Locally

```bash
npx @vscode/vsce package --out dist/mcp-audit-vscode.vsix
```
