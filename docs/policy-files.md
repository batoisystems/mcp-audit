# Policy Files

Policy files let teams set a default failure threshold, define expiring suppressions, and enforce local requirements.

```yaml
version: "1"
fail_on: high
suppressions:
  - id: MCP080
    target: remote-admin.delete_file
    reason: Accepted in a temporary local sandbox.
    expires: "2026-12-31"
```

Suppressions match by finding ID and target. Expired suppressions are ignored.

Supported policy checks:

- `blocked_tools`
- `restricted_paths`
- `allowed_registries`
- `require.auth_for_http`
- `require.pinned_packages`
- `require.tool_side_effect_labels`
- `require.no_hardcoded_secrets`

Use `mcp-audit policy check --path . --policy ./mcp-audit-policy.yaml` to evaluate only policy-defined requirements.

`allowed_registries` applies to Docker Compose image references and package references discovered during config detection. Docker Hub images are represented as `docker.io`; npm package runner references are represented as `npmjs.com`.

Baseline files are JSON:

```json
{
  "suppressions": [
    {
      "id": "MCP021",
      "target": "local-dev-server",
      "reason": "Accepted while migration is in progress.",
      "expires": "2026-12-31"
    }
  ]
}
```
