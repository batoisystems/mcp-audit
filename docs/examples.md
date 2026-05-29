# Examples

Scan the sample configs:

```bash
go run ./cmd/mcp-audit scan --path examples/sample-configs
```

Write SARIF:

```bash
go run ./cmd/mcp-audit scan --path examples/sample-configs --format sarif --out results.sarif
```

Load a sample policy and custom rule:

```bash
go run ./cmd/mcp-audit scan --path examples/sample-configs --policy examples/sample-configs/mcp-audit-policy.yaml --baseline examples/sample-configs/baseline.json --rules examples/sample-configs/custom-rule.yaml
```

Check policy only:

```bash
go run ./cmd/mcp-audit policy check --path examples/sample-configs --policy examples/sample-configs/mcp-audit-policy.yaml --fail-on none
```

Probe an HTTP endpoint without executing tools:

```bash
go run ./cmd/mcp-audit probe --url http://localhost:3000/mcp
```

Probe a stdio server with explicit command execution consent:

```bash
go run ./cmd/mcp-audit probe --stdio "node server.js" --allow-command-execution
```

Generate an SBOM:

```bash
go run ./cmd/mcp-audit sbom --path examples/sample-configs --out sbom.cdx.json
```

Write Batoi Guard evidence:

```bash
go run ./cmd/mcp-audit scan --path examples/sample-configs --format guard --out guard-evidence.json
```
