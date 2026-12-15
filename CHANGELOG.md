# Changelog

## v1.1.0 (2026-12-15)

### Added
- `--csv`: one row per host (status, host, port, IP, days left, expiry in UTC ISO 8601, issuer, subject, SANs, TLS version, cipher, key, signature algorithm, chain/hostname/self-signed flags, SHA-256 fingerprint, notes). In `--watch` mode the header is printed only once.
- `--fail-on warn|crit|never`: choose which statuses produce a non-zero exit code. `crit` keeps CI green on warnings; `never` is for report-only runs.
- `-o/--output FILE`: also write the report (table, JSON, Markdown or CSV, without colours) to a file; appended on each run in `--watch` mode. Works together with `-q`.
- 5 new tests (52 total).

### Fixed
- `-p/--port` accepted 0, negative and >65535 values.
- `-t/--timeout`, `-w/--workers` and `--watch` accepted 0 or negative values (a zero timeout made every check fail; zero workers crashed the thread pool).
- `--warn`/`--crit` accepted negative day counts; `-r/--retries` and `--min-rsa-bits` are range-checked too.
- A missing `-f` hosts file printed a raw `[Errno 2]` message, and a directory or binary file crashed with a traceback. All now give a clear error (exit 2). A UTF-8 BOM at the start of the file is ignored.

## v1.0.0
- Initial release.
