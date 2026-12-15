# Security

Douve filters MCP tool traffic; it is not a sandbox or an access-control
boundary. Use approved, least-privilege upstream identities and external
process, network and filesystem isolation. Filtering is best-effort.

Do not post secrets, raw sensitive output, or exploit details in public issues.
Report a suspected vulnerability privately to the repository maintainers via
GitHub's private vulnerability reporting feature if enabled. If it is not
available, contact the maintainers through an existing trusted private
channel; do not assume public issues are private.

No supported-version or security-response commitment is established yet.
See [distribution](docs/distribution.md) for dependency review, updates and
verification before installing an archive.
