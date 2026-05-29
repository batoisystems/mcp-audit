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

The GitHub release workflow signs release archives and `checksums.txt` with cosign keyless signing through GitHub OIDC. It writes `.bundle` files next to each signed artifact.

Verify a keyless signature with:

```bash
cosign verify-blob \
  --bundle dist/mcp-audit_v0.4.0_linux_amd64.tar.gz.bundle \
  --certificate-identity-regexp "https://github.com/batoisystems/mcp-audit/.github/workflows/release.yml@refs/tags/v.*" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  dist/mcp-audit_v0.4.0_linux_amd64.tar.gz
```

Private-key signing remains available as a local fallback for environments that cannot use GitHub OIDC.
