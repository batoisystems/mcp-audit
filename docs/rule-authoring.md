# Rule Authoring

Built-in rules are implemented in Go under `internal/rules`. Additional local rules can be loaded with `--rules`.

```yaml
rules:
  - id: ORG001
    title: Organization-specific browser tool
    severity: medium
    category: custom
    target: tool.text
    match:
      any:
        - field: tool.text
          contains: browser
        - field: command
          regex: "(?i)npx"
    message: Custom policy detected a risky server shape.
    remediation: Review this MCP server before enabling it.
```

Supported matchers are `equals`, `contains`, `regex`, `exists`, `all`, and `any`.

Supported fields include `name`, `command`, `args`, `env`, `transport`, `url`, `tool.name`, `tool.description`, `tool.text`, and `auth.type`.
