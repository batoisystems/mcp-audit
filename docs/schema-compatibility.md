# Schema Compatibility

`mcp-audit` publishes v1 JSON schemas for reports, policies, baselines, Batoi Guard exports, and SBOM metadata.

The v1 compatibility policy is:

- Additive optional properties are allowed in v1.
- Existing property names, required fields, and enum meanings remain stable in v1.
- Removing properties, changing required field types, or changing enum semantics requires a new major schema version.
- Producers should emit `schema_version` when the artifact format owns the top-level object. CycloneDX SBOMs carry the mcp-audit schema marker as a metadata property to preserve CycloneDX compatibility.

Schema changes are tracked in [schemas/CHANGELOG.md](../schemas/CHANGELOG.md).
