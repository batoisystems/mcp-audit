# Schema Changelog

## v1

- Added stable schema identifiers under `schemas/v1/`.
- Documented compatibility expectations for report, policy, baseline, SBOM, and Guard export schemas.
- Added `schema_version` to JSON reports emitted by `mcp-audit`.
- Added `mcp-audit:schema_version` SBOM metadata property for CycloneDX outputs.

Compatibility policy: v1 schemas may add optional properties without a major version change. Removing properties, changing required field types, or changing enum semantics requires a new major schema version.
