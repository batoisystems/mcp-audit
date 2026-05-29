# Release Signing

Release builds always generate SHA-256 checksums:

```bash
make release-snapshot VERSION=v0.3.0
```

To sign the checksum file with OpenSSL, set `MCP_AUDIT_SIGNING_KEY` to a private key path:

```bash
MCP_AUDIT_SIGNING_KEY=/path/to/private.pem make release-snapshot VERSION=v0.3.0
```

This writes:

- `dist/checksums.txt`
- `dist/checksums.txt.sig`

The GitHub release workflow includes a hook for a signing key secret. A production release process should store the key material in a secure signing system or replace this hook with keyless signing.
