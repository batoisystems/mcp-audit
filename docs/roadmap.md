# Roadmap

This roadmap summarizes the public direction for `mcp-audit`. Completed milestones describe the current open-source capability set; upcoming items describe areas we intend to harden before broader distribution.

## v0.1.0

- [x] Local config scan
- [x] Built-in rules
- [x] Markdown, JSON, and SARIF reports
- [x] GitHub Action

## v0.2.0

- [x] Runtime discovery probes
- [x] Runtime stdio probes with explicit command-execution consent
- [x] Expanded policy requirements
- [x] Baseline files
- [x] Package and Docker Compose config detection
- [x] Input schema risk checks

## v0.3.0

- [x] SBOM metadata
- [x] Provenance metadata
- [x] Registry trust checks
- [x] Docker image scan handoff metadata
- [x] VS Code extension prototype
- [x] Batoi Guard export format

## Marketplace Hardening

- [x] Stable JSON schemas for reports, policies, baselines, Guard exports, and SBOMs
- [x] Signed release artifact support
- [x] Broader MCP protocol compatibility tests
- [x] Packaged VS Code extension
- [x] Additional package registry trust policies

## Future Enhancements

- Stable v1 schemas with compatibility guarantees.
- Keyless signing or managed signing service integration.
- More MCP server compatibility fixtures.
- Richer package provenance and registry trust checks.
- Native VS Code problem matcher or diagnostics integration.
