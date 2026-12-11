# Changelog

## 2.1.0 - 2026-12-11

- Added OIDC login support, which also enables listing private repositories
- Added an image detail page showing tags and digests
- Display the full image name alongside a shortened digest
- Switched logging to `slog` with `slogflags`
- Container image now runs as a non-root user
