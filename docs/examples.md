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
go run ./cmd/mcp-audit scan --path examples/sample-configs --policy examples/sample-configs/mcp-audit-policy.yaml --rules examples/sample-configs/custom-rule.yaml
```
