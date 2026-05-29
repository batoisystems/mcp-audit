# SBOM

`mcp-audit sbom` generates an offline CycloneDX JSON SBOM.

```bash
mcp-audit sbom --path . --out sbom.cdx.json
```

The generator currently reads:

- `go.mod` module requirements
- `package.json` dependencies, dev dependencies, and optional dependencies
- Docker Compose service images

SBOM metadata includes the `mcp-audit` version, source path, generated timestamp, and Git commit when available. Docker image components include source-file and compose-service properties so downstream image scanners can pick them up.
