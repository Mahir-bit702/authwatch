# Security Policy

AuthWatch is a defensive educational tool. Please do not include real credentials,
session tokens, private IP inventories, or production logs in public bug reports.

The dashboard is designed to bind only to `127.0.0.1`. Treat any change that exposes
it to other network interfaces, weakens its response headers, or executes evidence as
code as a security-sensitive modification.

If you discover a security issue, open a GitHub issue containing only a minimal,
sanitized reproduction. Mark the title with `[SECURITY]` and avoid publishing secrets.
