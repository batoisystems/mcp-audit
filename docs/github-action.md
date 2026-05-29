# GitHub Action

Use the composite action after installing or downloading `mcp-audit` in the workflow environment.

```yaml
- uses: batoisystems/mcp-audit/.github/actions/mcp-audit@v0.1.0
  with:
    path: "."
    fail-on: "high"
```

The default output format is SARIF.
