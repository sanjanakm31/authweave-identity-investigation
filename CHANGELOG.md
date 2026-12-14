# Changelog

## 1.0.1 — 2026-12-14

- Fixed the frontend development dependency range for `@types/react-dom`.
  The package is published at `19.3.0`; the previous `^19.3.1` range could not
  be resolved from npm and caused the Docker frontend build to fail with
  `ETARGET`.
- No application behavior or database schema changes.
