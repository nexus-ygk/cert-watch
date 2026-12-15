# 🔐 Cert Watch

**Monitor the TLS certificates and TLS configuration of the domains you run — from your terminal or your CI.**

Single file. Python 3.8+ standard library only (`ssl`, `socket`, `concurrent.futures`). No `pip install`, no `cryptography`, no agents. Drop `cert_watch.py` into a repo, point it at your hosts, and let the exit code fail the build before your users see a certificate error.

```
python cert_watch.py example.com api.example.com:8443 --warn 30 --crit 7
```

> **Scope:** Cert Watch is for hosts **you own or are authorised to monitor**. It performs one ordinary TLS handshake per host (two if verification fails) — nothing more.

---

## Features

- ✅ **Expiry** — days until `notAfter`, with `--warn` / `--crit` thresholds (default 30 / 7)
- 🏷️ **Identity** — issuer, subject, DNS + IP SANs, serial, SHA-256 fingerprint
- 🎯 **Hostname match** — RFC 6125 style (leftmost-label wildcards only, IP SANs for IP targets, CN fallback only when there are no SANs)
- 🔗 **Chain verification** — against the system trust store, or your own CA bundle with `--cafile`
- 🪞 **Self-signed detection**
- 🔒 **TLS config** — negotiated protocol version and cipher; legacy TLS 1.0/1.1 flagged
- 🔑 **Key & signature** — RSA size, EC curve, Ed25519/Ed448; weak RSA (< 2048) and SHA-1/MD5 signatures flagged
- ⚡ **Concurrent** checks with per-connection timeout and automatic retry on transient resets
- 🖥️ **Output** — coloured table (`-v` for per-host details), `--json`, `--markdown` (perfect for `$GITHUB_STEP_SUMMARY`) or `--csv` (spreadsheets / inventories); `-o FILE` saves a copy
- 🚦 **CI exit codes** — `0` OK · `1` warning · `2` critical or error, tunable with `--fail-on warn|crit|never`
- 🔁 **`--watch N`** — re-check every N minutes
- 🔔 **`--webhook URL`** — POST a Discord/Slack-compatible summary when anything is WARN/CRIT

## Install

```bash
curl -O https://raw.githubusercontent.com/nexus-ygk/cert-watch/main/cert_watch.py
python3 cert_watch.py --help
```

Or download the latest **Source code (zip)** from [Releases](https://github.com/nexus-ygk/cert-watch/releases/latest), or clone the repo. That's it — there are no dependencies.

## Usage

```bash
# A few hosts (default port 443)
python cert_watch.py example.com www.example.com api.example.com:8443

# From a file (one HOST[:PORT] per line, # comments allowed) — see hosts.example.txt
python cert_watch.py -f hosts.txt

# Stricter thresholds, more detail
python cert_watch.py -f hosts.txt --warn 45 --crit 14 -v

# Machine-readable
python cert_watch.py -f hosts.txt --json > report.json
python cert_watch.py -f hosts.txt --markdown > report.md
python cert_watch.py -f hosts.txt --csv -o certs.csv      # open in Excel / Sheets

# Only fail CI on critical problems (warnings stay green)
python cert_watch.py -f hosts.txt --fail-on crit

# Internal services behind a private CA
python cert_watch.py -f internal.txt --cafile ./corp-root-ca.pem

# Keep watching every 60 minutes and ping Discord/Slack on problems
python cert_watch.py -f hosts.txt --watch 60 --webhook "$WEBHOOK_URL"
```

Host specs accept `host`, `host:port`, `[2001:db8::1]:443`, bare IPv6, and even pasted URLs (`https://example.com/path`). Duplicates are removed.

### Sample output

Live run against GitHub and the deliberately broken [badssl.com](https://badssl.com) test hosts:

```
$ python cert_watch.py github.com expired.badssl.com self-signed.badssl.com wrong.host.badssl.com
HOST                        STATUS  DAYS   EXPIRES (UTC)  ISSUER                              TLS      CIPHER                       KEY       NOTES
--------------------------  ------  -----  -------------  ----------------------------------  -------  ---------------------------  --------  -----
github.com:443              OK      53     2027-01-27     Sectigo Limited (Sectigo Public S…  TLS 1.3  TLS_AES_128_GCM_SHA256       EC P-256  valid
expired.badssl.com:443      CRIT    -4255  2015-04-12     COMODO CA Limited (COMODO RSA Dom…  TLS 1.2  ECDHE-RSA-AES128-GCM-SHA256  RSA 2048  expired 4255 day(s) ago
self-signed.badssl.com:443  CRIT    726    2028-11-30     BadSSL (*.badssl.com)               TLS 1.2  ECDHE-RSA-AES128-GCM-SHA256  RSA 2048  self-signed certificate
wrong.host.badssl.com:443   CRIT    86     2027-03-01     Let's Encrypt (YR2)                 TLS 1.2  ECDHE-RSA-AES128-GCM-SHA256  RSA 2048  hostname does not match certificate
```

With `-v`, each host also gets a detail block:

```
github.com:443  (48.202.91.176, 54 ms)
  subject   CN=github.com
  issuer    C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA DV E36
  SANs      github.com, www.github.com
  validity  2026-10-30 00:00 -> 2027-01-27 23:59 UTC
  key/sig   EC P-256 / ecdsa-with-SHA256
  chain     valid
  hostname  match
  sha256    7DC4D85CF1E310971225BC9A9257679043A243D70A3CC2A91CC5D389892C2776
```

## What gets flagged

| Check | Severity |
|---|---|
| Certificate expired, or ≤ `--crit` days left | 🔴 CRIT |
| ≤ `--warn` days left | 🟡 WARN |
| Not yet valid (`notBefore` in the future) | 🔴 CRIT |
| Hostname doesn't match SANs | 🔴 CRIT (`--ignore-hostname` to skip) |
| Self-signed | 🔴 CRIT (`--allow-self-signed` to skip) |
| Chain fails to verify (untrusted/missing intermediate, …) | 🔴 CRIT (`--ignore-chain` to skip, or `--cafile`) |
| Connection / DNS / handshake error | 🔴 ERROR (exit 2) |
| TLS 1.0 / 1.1 negotiated | 🟡 WARN |
| RSA key below `--min-rsa-bits` (default 2048) | 🟡 WARN |
| SHA-1 / MD5 signature on a CA-issued cert | 🟡 WARN |

OCSP stapling and Certificate Transparency checks are intentionally out of scope.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Everything OK |
| `1` | At least one WARN, nothing worse |
| `2` | At least one CRIT or ERROR (also used for bad CLI usage) |

`--fail-on crit` returns `0` for warnings (only CRIT/ERROR fail), and `--fail-on never` always returns `0` (report-only runs). Bad CLI usage still exits `2`.

## Options

```
HOST[:PORT] ...           hosts to check (default port 443)
-f, --file PATH           read hosts from file; repeatable
--warn DAYS               warn when <= DAYS left (default 30)
--crit DAYS               critical when <= DAYS left (default 7)
-t, --timeout SEC         per-connection timeout (default 10)
-r, --retries N           retries on transient network errors (default 2)
-w, --workers N           concurrent checks (default 10)
-p, --port N              default port when none given (default 443)
--cafile PEM              extra CA bundle (e.g. your internal CA)
--ignore-chain            chain verification failure is not critical
--ignore-hostname         hostname mismatch is not critical
--allow-self-signed       self-signed certs are not critical
--min-rsa-bits N          warn below this RSA size (default 2048)
--json | --markdown | --csv   output format (default: table)
-o, --output FILE         also write the report to FILE (no colours; appended in --watch mode)
--fail-on warn|crit|never which statuses give a non-zero exit code (default warn)
-v, --details             per-host certificate details (table mode)
--color | --no-color      force / disable colour (NO_COLOR is honoured)
--watch MINUTES           re-check every MINUTES until Ctrl-C
--webhook URL             POST summary on WARN/CRIT (env: CERT_WATCH_WEBHOOK)
-q, --quiet               no output, exit code only
```

## Webhooks (Discord / Slack)

When any host is WARN or CRIT, Cert Watch POSTs JSON like:

```json
{
  "content": "**Cert Watch** - 4 host(s): 1 ok, 3 crit\n🔴 `expired.badssl.com:443` CRIT: expired 4255 day(s) ago\n…",
  "text":    "…same message…",
  "username": "Cert Watch"
}
```

`content` is what Discord reads, `text` is what Slack incoming webhooks read, so the same URL format works for both. Messages are capped below Discord's 2000-character limit. In `--watch` mode a webhook is only sent when the set of problems changes, so you aren't paged every interval for the same issue. Pass the URL via the `CERT_WATCH_WEBHOOK` environment variable to keep it out of shell history and CI logs. Standard `HTTPS_PROXY` / `NO_PROXY` variables are honoured.

## GitHub Actions (scheduled daily)

Commit `cert_watch.py` and a `hosts.txt`, then add `.github/workflows/cert-watch.yml`:

```yaml
name: Cert Watch

on:
  schedule:
    - cron: "17 7 * * *"     # daily at 07:17 UTC
  workflow_dispatch:          # allow manual runs
  push:
    paths: ["hosts.txt", "cert_watch.py"]

permissions:
  contents: read

jobs:
  certs:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Check certificates
        shell: bash            # explicit bash => -eo pipefail, so the exit code survives tee
        env:
          CERT_WATCH_WEBHOOK: ${{ secrets.CERT_WATCH_WEBHOOK }}   # optional
        run: |
          python cert_watch.py -f hosts.txt --warn 30 --crit 7 --markdown \
            | tee -a "$GITHUB_STEP_SUMMARY"

      - name: Save JSON report
        if: always()
        run: python cert_watch.py -f hosts.txt --json > report.json || true

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: cert-watch-report
          path: report.json
```

The job fails (red ❌ + GitHub email) on WARN or CRIT, the Markdown table lands on the run's summary page, and the optional webhook pings your channel. Want warnings to stay green? Add `--fail-on crit` so only critical problems and errors fail the job.

## What's new in 1.1.0

- `--csv` output and `-o/--output FILE`
- `--fail-on warn|crit|never` to choose which statuses fail the exit code
- Input validation: ports must be 1-65535, `-t`/`-w`/`--watch` must be > 0, `--warn`/`--crit` can't be negative, and a missing or unreadable `-f` hosts file gives a clear message

See [CHANGELOG.md](CHANGELOG.md).

## How it works

1. Opens a TCP connection and performs a TLS handshake with SNI using a **verifying** context (system CAs or `--cafile`). Hostname checking is disabled at this stage so chain validity and hostname match are reported separately.
2. If verification fails, the reason is recorded and a second **non-verifying** handshake fetches the certificate anyway so it can still be inspected (and, for legacy-only servers, a permissive context reveals the old protocol).
3. The leaf certificate's DER is parsed by a small built-in ASN.1 reader to get names, SANs, validity, key type/size and signature algorithm — no third-party libraries.
4. Results are scored against the policy, printed, and the worst status becomes the exit code.

## Development

```bash
python -m unittest -v test_cert_watch.py
```

The test suite is fully offline: TLS handshakes are mocked with embedded test certificates, covering date math, threshold logic, `host:port` parsing (incl. IPv6 and URLs), DER parsing, hostname/wildcard rules, retry behaviour, every output format, the webhook payload and CLI exit codes.

## License

[MIT](LICENSE) © 2026 [w8eyzzz](https://github.com/nexus-ygk)
