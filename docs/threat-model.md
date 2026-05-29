# Threat Model

`mcp-audit` focuses on MCP risks before an agent connects to a server.

Covered threats include malicious MCP servers, compromised packages, poisoned tool descriptions, unsafe tool chains, unauthenticated remote servers, secrets leakage, prompt injection, data exfiltration, excessive agent authority, and unsafe local command launchers.

The scanner runs offline by default and does not execute MCP tools.
