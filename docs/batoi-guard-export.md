# Batoi Guard Export

Use the Guard export format when findings need to be ingested as evidence.

```bash
mcp-audit scan --path . --format guard --out guard-evidence.json
```

The export includes:

- schema version
- tool name and version
- generated timestamp
- target path and config files
- scanned server names
- risk summary
- finding evidence mapped to Guard-style control records

The schema is intentionally simple while the project is pre-1.0 and may evolve before a stable release.
