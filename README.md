# mcp-audit

Security auditing and policy checks for Model Context Protocol servers and agent toolchains.

`mcp-audit` helps developers and security teams inspect MCP configurations, exposed tools, resources, prompts, auth settings, and risky runtime behavior before connecting them to AI agents.

The goal is simple: run one command and understand whether an MCP server is safe enough to connect to an agent.

## Features

- Scan MCP client and server configs
- Detect MCP launchers in `package.json` and Docker Compose
- Detect risky tool exposure
- Detect unsafe command launch patterns
- Detect hardcoded secrets
- Review auth and transport risks
- Identify prompt-injection and tool-poisoning surfaces
- Flag broad filesystem and data-exfiltration paths
- Apply policy, baseline suppression, and custom YAML rules
- Probe HTTP and stdio MCP servers in discovery-only mode
- Generate CycloneDX SBOMs with provenance metadata
- Export Markdown, JSON, SARIF, and Batoi Guard evidence
- Run in CI with severity thresholds

## Install

From source:

```bash
go install github.com/batoi/mcp-audit/cmd/mcp-audit@latest
```

For local development:

```bash
git clone https://github.com/batoi/mcp-audit.git
cd mcp-audit
go test ./...
go run ./cmd/mcp-audit version
```

## Quickstart

```bash
mcp-audit scan --path .
mcp-audit scan --config ./mcp.json --format markdown --out report.md
mcp-audit scan --path . --format sarif --out results.sarif --fail-on high
mcp-audit scan --path . --policy ./mcp-audit-policy.yaml --baseline ./baseline.json --rules ./rules/custom.yaml
mcp-audit policy check --path . --policy ./mcp-audit-policy.yaml
mcp-audit probe --url http://localhost:3000/mcp
mcp-audit sbom --path . --out sbom.cdx.json
mcp-audit scan --path . --format guard --out guard-evidence.json
```

Try the sample configs from a checkout:

```bash
go run ./cmd/mcp-audit scan --path examples/sample-configs
```

## Example Report

Markdown reports include:

- Executive summary
- Risk score
- Findings by severity
- Tool inventory
- Auth and transport review
- Remediation checklist
- Raw finding appendix

JSON is intended for automation. SARIF is intended for GitHub code scanning and other security tooling.

Batoi Guard export is available with:

```bash
mcp-audit scan --path . --format guard --out guard-evidence.json
```

## Policy and Custom Rules

Use `--policy` to apply local suppressions and a default failure threshold:

```yaml
version: "1"
fail_on: high
suppressions:
  - id: MCP080
    target: local-debug-tool
    reason: Allowed only in the local sandbox.
    expires: "2026-12-31"
```

Policy checks also support blocked tools, restricted paths, and required controls:

```yaml
blocked_tools:
  - run_shell
restricted_paths:
  - "~/.ssh"
allowed_registries:
  - ghcr.io
  - npmjs.com
require:
  auth_for_http: true
  pinned_packages: true
  tool_side_effect_labels: true
  no_hardcoded_secrets: true
```

Use `--baseline baseline.json` to suppress known findings in CI while still reporting new findings.

Schemas for reports, policies, baselines, Guard exports, and SBOMs are published under `schemas/`.

## SBOM and Provenance

Generate an offline CycloneDX SBOM from local project metadata:

```bash
mcp-audit sbom --path . --out sbom.cdx.json
```

The SBOM includes Go module requirements, npm dependencies, Docker Compose images, tool metadata, source path, Git commit when available, and Docker image properties that downstream image scanners can consume.

Use `--rules` to load additional YAML rules:

```yaml
rules:
  - id: ORG001
    title: Browser automation tool
    severity: medium
    category: custom
    target: tool.text
    match:
      any:
        - field: tool.text
          contains: browser
    message: Custom policy detected a browser-capable tool.
    remediation: Review browser automation permissions before enabling this server.
```

## Runtime Probe

`probe --url` sends a discovery-only JSON-RPC `initialize` request followed by `tools/list` to an HTTP MCP endpoint. It does not execute MCP tools.

`probe --stdio` is also discovery-only, but it executes the local server command. It requires `--allow-command-execution`, runs with a timeout, avoids shell wrapping, and sends only `initialize` and `tools/list`.

## Supported MCP Clients and Configs

The MVP detects common local JSON configurations, including:

- `claude_desktop_config.json`
- Cursor MCP config JSON files
- VS Code `.vscode/mcp.json`
- `mcp.json`
- `.mcp.json`
- generic JSON files containing `mcpServers`
- `package.json` scripts that appear to launch MCP servers
- Docker Compose services that appear to run MCP servers

## Release Builds

```bash
make release-snapshot VERSION=v0.3.0
```

Release snapshots produce `.tar.gz` archives for Darwin and Linux on amd64 and arm64, plus SHA-256 checksums.

Optional checksum signing is supported:

```bash
MCP_AUDIT_SIGNING_KEY=/path/to/private.pem make release-snapshot VERSION=v0.3.0
```

See [docs/release-signing.md](docs/release-signing.md).

## VS Code Extension Prototype

A minimal VS Code extension prototype lives in `vscode-extension/`. It contributes `mcp-audit: Scan Workspace` and opens a Markdown scan report in an editor tab.

Package it locally:

```bash
cd vscode-extension
npx @vscode/vsce package --out dist/mcp-audit-vscode.vsix
```

Before public Marketplace submission, confirm the publisher ID, add final icon/screenshots, install the VSIX manually, and consider publishing as a pre-release first. See [docs/vscode-extension.md](docs/vscode-extension.md).

## Supported Checks

Built-in and policy checks cover:

- Dangerous shell tools
- Broad filesystem tools
- Database write tools
- Browser automation tools
- Cloud admin and Git write tools
- Shell command launchers
- Unpinned `npx` packages
- `curl` or `wget` piped to shell
- Hardcoded secrets
- Unauthenticated HTTP MCP servers
- Prompt-injection language in tool descriptions
- Sensitive home-directory exposure
- SSH key and cloud config exposure
- Read plus network exfiltration paths
- Missing and overly broad tool input schemas
- Disallowed Docker and package registries

## GitHub Action

```yaml
name: MCP Audit

on:
  pull_request:
  push:
    branches: [main]

jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: batoi/mcp-audit/.github/actions/mcp-audit@v0.1.0
        with:
          path: "."
          fail-on: "high"
```

## Security Model

`mcp-audit` is offline by default. It does not upload findings and does not execute MCP tools during local scans. Runtime probing is discovery-only. Stdio probing requires explicit `--allow-command-execution` because it starts a local server command, but it still sends only initialization and tool-list requests.

See [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md).

## Roadmap

### v0.1.0

- Complete: local scan, built-in rules, Markdown/JSON/SARIF, GitHub Action, sample configs, documentation

### v0.2.0

- Complete: runtime discovery probes, policy files, baseline suppressions, YAML rules, package/Docker Compose detection, input schema checks

### v0.3.0

- Complete: SBOM and provenance metadata, registry trust checks, Docker image handoff metadata, Guard export, VS Code extension prototype, hardening schemas, signed-release support, packaged VSIX verification

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), run `go test ./...`, and include focused fixtures for new security checks.

## License

Apache-2.0. See [LICENSE](LICENSE).
