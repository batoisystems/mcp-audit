# Roadmap

This roadmap summarizes the public direction for `mcp-audit`. Completed milestones describe the current open-source capability set; future items describe planned hardening areas.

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
- [x] VS Code extension
- [x] Batoi Guard export format

## Marketplace Hardening

- [x] Stable JSON schemas for reports, policies, baselines, Guard exports, and SBOMs
- [x] Signed release artifact support
- [x] Broader MCP protocol compatibility tests
- [x] Packaged VS Code extension
- [x] Additional package registry trust policies

## v0.4.0

- [x] Stable v1 schemas with documented compatibility guarantees
- [x] Keyless signing workflow for release artifacts
- [x] More MCP server compatibility fixtures for protocol edge cases and discovery behavior
- [x] Richer offline package provenance and registry trust fixtures
- [x] Native VS Code diagnostics integration for the Problems panel

## Future Enhancements

- Package age indicators from trusted registry metadata.
- Additional MCP protocol compatibility fixtures as the protocol and common servers evolve.
- Managed signing service integration options for organizations that do not use GitHub OIDC.
- Deeper provenance policy controls for direct and transitive dependencies.
