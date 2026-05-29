# Contributing

Thanks for helping improve `mcp-audit`.

## Development

```bash
go test ./...
go run ./cmd/mcp-audit version
go run ./cmd/mcp-audit scan --path examples/sample-configs
```

Keep changes small, documented, and covered by focused tests. Security checks should include a positive test case and avoid leaking secrets in output.

## Rule Contributions

Rules should identify a concrete MCP security risk, include remediation guidance, and avoid excessive false positives. YAML rule loading is planned, but MVP checks live in Go.
