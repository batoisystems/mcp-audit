# SBOM

`mcp-audit sbom` generates an offline CycloneDX JSON SBOM.

```bash
mcp-audit sbom --path . --out sbom.cdx.json
```

The generator currently reads:

- `go.mod` module requirements
- `package.json` dependencies, dev dependencies, and optional dependencies
- Docker Compose service images

SBOM metadata includes the `mcp-audit` version, schema marker, source path, generated timestamp, and Git commit when available.

Component provenance properties include source file, ecosystem, lockfile when present, pinned-version status, and dependency scope where it can be inferred offline. Docker image components also include compose-service and raw image properties so downstream image scanners can pick them up.
