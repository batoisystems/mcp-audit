# Policy Files

Policy files let teams set a default failure threshold and define expiring suppressions.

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
