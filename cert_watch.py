#!/usr/bin/env python3
"""
Cert Watch - monitor the TLS certificates and TLS configuration of hosts you run.

Single file, standard library only. Designed to be dropped into CI:

    python cert_watch.py example.com api.example.com:8443
    python cert_watch.py -f hosts.txt --warn 30 --crit 7 --markdown

Exit codes: 0 = all OK, 1 = at least one WARN, 2 = at least one CRIT or error.

Author: w8eyzzz (https://github.com/nexus-ygk) - MIT License
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime as dt
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
import warnings
from dataclasses import dataclass, field
from typing import Any, Iterable

__version__ = "1.1.0"
USER_AGENT = f"cert-watch/{__version__} (+https://github.com/nexus-ygk/cert-watch)"

OK, WARN, CRIT = 0, 1, 2
STATUS_NAMES = {OK: "OK", WARN: "WARN", CRIT: "CRIT"}

# --------------------------------------------------------------------------- #
# Host parsing
# --------------------------------------------------------------------------- #


class HostParseError(ValueError):
    pass


def parse_host(spec: str, default_port: int = 443) -> tuple[str, int]:
    """Parse ``host``, ``host:port``, ``[v6]:port``, bare IPv6 or a URL.

    >>> parse_host("example.com:8443")
    ('example.com', 8443)
    """
    s = spec.strip()
    if not s:
        raise HostParseError("empty host")
    # Tolerate URLs pasted from a browser: https://example.com/path
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s)
    if m:
        s = s[m.end():]
        s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in s:
            s = s.rsplit("@", 1)[1]
    port = default_port
    if s.startswith("["):
        end = s.find("]")
        if end == -1:
            raise HostParseError(f"unterminated IPv6 literal: {spec!r}")
        host, rest = s[1:end], s[end + 1:]
        if rest:
            if not rest.startswith(":"):
                raise HostParseError(f"garbage after IPv6 literal: {spec!r}")
            port = _parse_port(rest[1:], spec)
    elif s.count(":") > 1:
        host = s  # bare IPv6 address, no port
    elif ":" in s:
        host, p = s.rsplit(":", 1)
        port = _parse_port(p, spec)
    else:
        host = s
    host = host.strip().rstrip(".")
    if not host:
        raise HostParseError(f"missing hostname: {spec!r}")
    if any(c.isspace() for c in host):
        raise HostParseError(f"whitespace in hostname: {spec!r}")
    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise HostParseError(f"invalid IPv6 address: {spec!r}") from None
    return host, port


def _parse_port(p: str, spec: str) -> int:
    if not p.isdigit():
        raise HostParseError(f"invalid port in {spec!r}")
    port = int(p)
    if not 1 <= port <= 65535:
        raise HostParseError(f"port out of range in {spec!r}")
    return port


class HostsFileError(ValueError):
    pass


def read_hosts_file(path: str) -> list[str]:
    """Read host specs from a file: one per line, ``#`` comments, blank lines ok.

    Raises HostsFileError with a readable message for a missing, unreadable,
    or binary file."""
    out = []
    try:
        fh = open(path, encoding="utf-8-sig")
    except FileNotFoundError:
        raise HostsFileError(f"hosts file not found: {path}") from None
    except IsADirectoryError:
        raise HostsFileError(f"hosts file is a directory: {path}") from None
    except PermissionError:
        raise HostsFileError(f"no permission to read hosts file: {path}") from None
    except OSError as e:
        raise HostsFileError(f"cannot read hosts file {path}: {e.strerror or e}") from None
    with fh:
        try:
            lines = fh.readlines()
        except UnicodeDecodeError:
            raise HostsFileError(f"hosts file is not UTF-8 text: {path}") from None
        for line in lines:
            line = line.split("#", 1)[0].strip()
            if line:
                out.extend(line.split())
    return out


# --------------------------------------------------------------------------- #
# Minimal DER / X.509 parser (enough for monitoring, no third-party deps)
# --------------------------------------------------------------------------- #

OID_NAMES = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
    "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber",
    "1.2.840.113549.1.9.1": "emailAddress",
}
SIG_ALGS = {
    "1.2.840.113549.1.1.4": "md5WithRSA",
    "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA",
    "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
EC_CURVES = {
    "1.2.840.10045.3.1.7": ("P-256", 256),
    "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521),
    "1.3.132.0.10": ("secp256k1", 256),
    "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256),
    "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
}


class DERError(ValueError):
    pass


def _tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """Read one TLV at ``pos``. Returns (tag, value, next_pos)."""
    if pos + 2 > len(data):
        raise DERError("truncated TLV")
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise DERError("bad length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    end = pos + length
    if end > len(data):
        raise DERError("truncated value")
    return tag, data[pos:end], end


def _children(data: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(data):
        tag, val, pos = _tlv(data, pos)
        out.append((tag, val))
    return out


def _oid(data: bytes) -> str:
    if not data:
        raise DERError("empty OID")
    first = data[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    val = 0
    for b in data[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(val)
            val = 0
    return ".".join(map(str, parts))


def _string(tag: int, data: bytes) -> str:
    if tag == 0x1E:
        return data.decode("utf-16-be", "replace")
    if tag == 0x1C:
        return data.decode("utf-32-be", "replace")
    if tag == 0x14:
        return data.decode("latin-1")
    return data.decode("utf-8", "replace")


def _time(tag: int, data: bytes) -> dt.datetime:
    s = data.decode("ascii").rstrip("Z")
    if tag == 0x17:  # UTCTime YYMMDDHHMM[SS]Z
        yy = int(s[:2])
        s = ("19" if yy >= 50 else "20") + s
    fmt = "%Y%m%d%H%M%S" if len(s) >= 14 else "%Y%m%d%H%M"
    return dt.datetime.strptime(s[:14] if len(s) >= 14 else s, fmt).replace(tzinfo=dt.timezone.utc)


def _name(data: bytes) -> list[tuple[str, str]]:
    attrs = []
    for _, rdn in _children(data):           # SET
        for _, atv in _children(rdn):         # SEQUENCE {oid, value}
            kids = _children(atv)
            if len(kids) >= 2:
                oid = _oid(kids[0][1])
                attrs.append((OID_NAMES.get(oid, oid), _string(*kids[1])))
    return attrs


def format_name(attrs: list[tuple[str, str]]) -> str:
    return ", ".join(f"{k}={v}" for k, v in attrs)


def name_get(attrs: list[tuple[str, str]], key: str) -> str | None:
    for k, v in attrs:
        if k == key:
            return v
    return None


def parse_certificate(der: bytes) -> dict[str, Any]:
    """Parse the fields Cert Watch needs out of a DER-encoded X.509 certificate."""
    tag, cert, _ = _tlv(der, 0)
    if tag != 0x30:
        raise DERError("certificate is not a SEQUENCE")
    tbs_tag, tbs, _ = _tlv(cert, 0)
    fields = _children(tbs)
    i = 0
    if fields and fields[0][0] == 0xA0:  # explicit version
        i += 1
    serial = int.from_bytes(fields[i][1], "big"); i += 1
    sig_oid = _oid(_children(fields[i][1])[0][1]); i += 1
    issuer_raw = fields[i][1]; i += 1
    validity = _children(fields[i][1]); i += 1
    subject_raw = fields[i][1]; i += 1
    spki = fields[i][1]; i += 1

    info: dict[str, Any] = {
        "serial": format(serial, "X"),
        "signature_algorithm": SIG_ALGS.get(sig_oid, sig_oid),
        "issuer": _name(issuer_raw),
        "subject": _name(subject_raw),
        "not_before": _time(*validity[0]),
        "not_after": _time(*validity[1]),
        "self_issued": issuer_raw == subject_raw,
        "san_dns": [],
        "san_ip": [],
        "is_ca": False,
        "sha256": hashlib.sha256(der).hexdigest().upper(),
    }
    info["key_type"], info["key_bits"] = _key_info(spki)

    for tag, val in fields[i:]:
        if tag != 0xA3:
            continue
        for _, ext in _children(_children(val)[0][1]):
            kids = _children(ext)
            oid = _oid(kids[0][1])
            octets = kids[-1][1]
            if oid == "2.5.29.17":  # subjectAltName
                for gtag, gval in _children(_children(octets)[0][1] if octets[:1] == b"\x30" else b""):
                    if gtag == 0x82:
                        info["san_dns"].append(gval.decode("ascii", "replace"))
                    elif gtag == 0x87 and len(gval) in (4, 16):
                        info["san_ip"].append(str(ipaddress.ip_address(gval)))
            elif oid == "2.5.29.19":  # basicConstraints
                bc = _children(_children(octets)[0][1]) if octets else []
                info["is_ca"] = bool(bc and bc[0][0] == 0x01 and bc[0][1] != b"\x00")
    return info


def _key_info(spki: bytes) -> tuple[str, int | None]:
    try:
        alg, bits = _children(spki)[:2]
        alg_kids = _children(alg[1])
        oid = _oid(alg_kids[0][1])
        key = bits[1][1:]  # drop "unused bits" byte
        if oid in ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"):
            n = _children(_children(key)[0][1])[0][1]
            return "RSA", int.from_bytes(n, "big").bit_length()
        if oid == "1.2.840.10045.2.1":
            curve = _oid(alg_kids[1][1]) if len(alg_kids) > 1 and alg_kids[1][0] == 0x06 else ""
            name, size = EC_CURVES.get(curve, (curve or "EC", None))
            return f"EC {name}", size
        if oid == "1.3.101.112":
            return "Ed25519", 256
        if oid == "1.3.101.113":
            return "Ed448", 456
        if oid == "1.2.840.10040.4.1":
            p = _children(alg_kids[1][1])[0][1]
            return "DSA", int.from_bytes(p, "big").bit_length()
        return oid, None
    except (DERError, IndexError):
        return "unknown", None


# --------------------------------------------------------------------------- #
# Hostname matching (RFC 6125 style, leftmost-label wildcards only)
# --------------------------------------------------------------------------- #


def _norm(name: str) -> str:
    name = name.strip().rstrip(".").lower()
    try:
        return name.encode("idna").decode("ascii")
    except UnicodeError:
        return name


def dns_name_matches(pattern: str, host: str) -> bool:
    pattern, host = _norm(pattern), _norm(host)
    if not pattern or not host:
        return False
    if "*" not in pattern:
        return pattern == host
    p_labels, h_labels = pattern.split("."), host.split(".")
    # Wildcard only as the entire leftmost label, and never for a bare TLD/eTLD+0.
    if p_labels[0] != "*" or "*" in ".".join(p_labels[1:]) or len(p_labels) < 3:
        return False
    if len(p_labels) != len(h_labels):
        return False
    return p_labels[1:] == h_labels[1:] and h_labels[0] != ""


def hostname_matches(host: str, cert: dict[str, Any]) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return any(ipaddress.ip_address(x) == ip for x in cert.get("san_ip", []))
    names = cert.get("san_dns") or []
    if not names:  # legacy fallback: CN only when there are no DNS SANs
        cn = name_get(cert.get("subject", []), "CN")
        names = [cn] if cn else []
    return any(dns_name_matches(n, host) for n in names)


# --------------------------------------------------------------------------- #
# Checking
# --------------------------------------------------------------------------- #


@dataclass
class Result:
    host: str
    port: int
    status: int = OK
    error: str | None = None
    cert: dict[str, Any] | None = None
    days_left: int | None = None
    hostname_match: bool | None = None
    self_signed: bool | None = None
    chain_valid: bool | None = None
    chain_error: str | None = None
    tls_version: str | None = None
    cipher: str | None = None
    cipher_bits: int | None = None
    ip: str | None = None
    elapsed_ms: int | None = None
    problems: list[tuple[int, str]] = field(default_factory=list)

    @property
    def target(self) -> str:
        h = f"[{self.host}]" if ":" in self.host else self.host
        return f"{h}:{self.port}"

    @property
    def status_name(self) -> str:
        return "ERROR" if self.error else STATUS_NAMES[self.status]

    def to_dict(self) -> dict[str, Any]:
        c = self.cert or {}
        return {
            "host": self.host,
            "port": self.port,
            "ip": self.ip,
            "status": self.status_name,
            "error": self.error,
            "days_left": self.days_left,
            "not_before": c["not_before"].isoformat() if c else None,
            "not_after": c["not_after"].isoformat() if c else None,
            "issuer": format_name(c["issuer"]) if c else None,
            "subject": format_name(c["subject"]) if c else None,
            "san_dns": c.get("san_dns", []) if c else [],
            "san_ip": c.get("san_ip", []) if c else [],
            "serial": c.get("serial") if c else None,
            "sha256_fingerprint": c.get("sha256") if c else None,
            "signature_algorithm": c.get("signature_algorithm") if c else None,
            "key_type": c.get("key_type") if c else None,
            "key_bits": c.get("key_bits") if c else None,
            "hostname_match": self.hostname_match,
            "self_signed": self.self_signed,
            "chain_valid": self.chain_valid,
            "chain_error": self.chain_error,
            "tls_version": self.tls_version,
            "cipher": self.cipher,
            "cipher_bits": self.cipher_bits,
            "elapsed_ms": self.elapsed_ms,
            "problems": [{"severity": STATUS_NAMES[s], "message": m} for s, m in self.problems],
        }


@dataclass
class Policy:
    warn_days: int = 30
    crit_days: int = 7
    ignore_chain: bool = False
    ignore_hostname: bool = False
    allow_self_signed: bool = False
    min_rsa_bits: int = 2048


def verify_context(cafile: str | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.check_hostname = False  # we match hostnames ourselves, reported separately
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def probe_context(legacy: bool = False) -> ssl.SSLContext:
    """Non-verifying context used only to *read* a cert that failed verification.

    With ``legacy=True`` it also allows old protocols/ciphers so servers that
    only speak TLS 1.0/1.1 can still be inspected (and flagged).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if legacy:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except (ValueError, ssl.SSLError):
                pass
    return ctx


def _handshake(host: str, port: int, timeout: float, ctx: ssl.SSLContext,
               retries: int = 2) -> dict[str, Any]:
    """TLS handshake, retried on transient failures (reset, abort, timeout)."""
    for attempt in range(retries + 1):
        try:
            return _handshake_once(host, port, timeout, ctx)
        except (ConnectionResetError, ConnectionAbortedError, socket.timeout, ssl.SSLEOFError):
            if attempt >= retries:
                raise
            time.sleep(min(1.0 * 2 ** attempt, 8.0))  # 1s, 2s, 4s ... backoff
    raise AssertionError("unreachable")


def _handshake_once(host: str, port: int, timeout: float, ctx: ssl.SSLContext) -> dict[str, Any]:
    sni = None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        sni = host
    with socket.create_connection((host, port), timeout=timeout) as raw:
        peer = raw.getpeername()
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            cipher = tls.cipher() or (None, None, None)
            return {
                "der": tls.getpeercert(binary_form=True),
                "version": tls.version(),
                "cipher": cipher[0],
                "bits": cipher[2],
                "ip": peer[0] if peer else None,
            }


def check_host(host: str, port: int, timeout: float = 10.0, cafile: str | None = None,
               policy: Policy | None = None, now: dt.datetime | None = None,
               retries: int = 2) -> Result:
    """Connect to ``host:port`` and return a fully evaluated :class:`Result`."""
    policy = policy or Policy()
    res = Result(host=host, port=port)
    start = time.monotonic()
    hs = None
    try:
        try:
            hs = _handshake(host, port, timeout, verify_context(cafile), retries)
            res.chain_valid = True
        except ssl.SSLCertVerificationError as e:
            res.chain_valid = False
            res.chain_error = getattr(e, "verify_message", None) or str(e)
            hs = _handshake(host, port, timeout, probe_context(), retries)
        except ssl.SSLError as e:
            # Handshake refused by the strict context (e.g. legacy TLS); retry permissively
            # so we can still report what the server offers.
            res.chain_valid = False
            res.chain_error = f"handshake failed with default settings: {e.reason or e}"
            hs = _handshake(host, port, timeout, probe_context(legacy=True), retries)
    except socket.timeout:
        res.error = f"timed out after {timeout:g}s" + (f" ({retries + 1} attempts)" if retries else "")
    except socket.gaierror as e:
        res.error = f"DNS lookup failed: {e.strerror or e}"
    except ConnectionRefusedError:
        res.error = "connection refused"
    except (ConnectionResetError, ConnectionAbortedError, ssl.SSLEOFError) as e:
        res.error = f"connection reset by peer ({type(e).__name__})" + (
            f" after {retries + 1} attempts" if retries else "")
    except ssl.SSLError as e:
        res.error = f"TLS handshake failed: {e.reason or e}"
    except OSError as e:
        res.error = f"{type(e).__name__}: {e.strerror or e}"
    res.elapsed_ms = int((time.monotonic() - start) * 1000)

    if hs is not None:
        res.tls_version, res.cipher, res.cipher_bits, res.ip = (
            hs["version"], hs["cipher"], hs["bits"], hs["ip"])
        if not hs["der"]:
            res.error = "server presented no certificate"
        else:
            try:
                res.cert = parse_certificate(hs["der"])
            except (DERError, IndexError, ValueError) as e:
                res.error = f"could not parse certificate: {e}"
    return evaluate(res, policy, now)


def days_until(when: dt.datetime, now: dt.datetime | None = None) -> int:
    """Whole days until ``when`` (floor). Negative once expired."""
    now = now or dt.datetime.now(dt.timezone.utc)
    return int((when - now).total_seconds() // 86400)


def classify_days(days: int, warn_days: int, crit_days: int) -> int:
    if days < 0 or days <= crit_days:
        return CRIT
    if days <= warn_days:
        return WARN
    return OK


def evaluate(res: Result, policy: Policy, now: dt.datetime | None = None) -> Result:
    """Fill in derived fields and the overall status from the raw check data."""
    now = now or dt.datetime.now(dt.timezone.utc)
    res.problems = []
    if res.error or not res.cert:
        res.error = res.error or "no certificate data"
        res.status = CRIT
        res.problems.append((CRIT, res.error))
        return res
    c = res.cert
    add = res.problems.append

    res.days_left = days_until(c["not_after"], now)
    sev = classify_days(res.days_left, policy.warn_days, policy.crit_days)
    if res.days_left < 0:
        add((CRIT, f"expired {-res.days_left} day(s) ago"))
    elif sev != OK:
        add((sev, f"expires in {res.days_left} day(s)"))
    if c["not_before"] > now:
        add((CRIT, "certificate not yet valid"))

    res.hostname_match = hostname_matches(res.host, c)
    if not res.hostname_match and not policy.ignore_hostname:
        add((CRIT, "hostname does not match certificate"))

    res.self_signed = bool(c["self_issued"]) or (
        res.chain_error is not None and "self-signed" in res.chain_error.lower()
        and "in certificate chain" not in res.chain_error.lower())
    if res.self_signed and not policy.allow_self_signed:
        add((CRIT, "self-signed certificate"))

    if res.chain_valid is False and not policy.ignore_chain:
        msg = res.chain_error or "unknown error"
        redundant = (res.self_signed and "self-signed" in msg.lower()) or \
                    (res.days_left < 0 and "expired" in msg.lower())
        if not redundant and not (policy.allow_self_signed and res.self_signed):
            add((CRIT, f"chain verification failed: {msg}"))

    if res.tls_version in ("SSLv3", "TLSv1", "TLSv1.1"):
        add((WARN, f"legacy protocol {res.tls_version}"))
    if c.get("key_type") == "RSA" and c.get("key_bits") and c["key_bits"] < policy.min_rsa_bits:
        add((WARN, f"weak RSA key ({c['key_bits']} bits)"))
    if c.get("signature_algorithm") in ("md5WithRSA", "sha1WithRSA", "ecdsa-with-SHA1") and not res.self_signed:
        add((WARN, f"weak signature algorithm {c['signature_algorithm']}"))

    res.status = max((s for s, _ in res.problems), default=OK)
    return res


def check_all(targets: Iterable[tuple[str, int]], workers: int = 10, **kw: Any) -> list[Result]:
    targets = list(targets)
    if not targets:
        return []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as ex:
        futs = [ex.submit(check_host, h, p, **kw) for h, p in targets]
        return [f.result() for f in futs]  # preserve input order


def overall_exit_code(results: list[Result]) -> int:
    return max((r.status for r in results), default=OK)


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

ANSI = {"OK": "\033[32m", "WARN": "\033[33m", "CRIT": "\033[31m", "ERROR": "\033[1;31m",
        "dim": "\033[2m", "bold": "\033[1m", "reset": "\033[0m"}
EMOJI = {"OK": "🟢", "WARN": "🟡", "CRIT": "🔴", "ERROR": "🔴"}
_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def use_color(stream=sys.stdout, force: bool | None = None) -> bool:
    if force is not None:
        return force
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def _short_issuer(r: Result) -> str:
    if not r.cert:
        return "-"
    iss = r.cert["issuer"]
    o, cn = name_get(iss, "O"), name_get(iss, "CN")
    if o and cn and cn != o:
        return f"{o} ({cn})"
    return o or cn or "-"


def _key(r: Result) -> str:
    if not r.cert:
        return "-"
    kt, kb = r.cert.get("key_type"), r.cert.get("key_bits")
    if kt == "RSA" and kb:
        return f"RSA {kb}"
    return kt or "-"


def _notes(r: Result) -> str:
    if r.error:
        return r.error
    msgs = [m for _, m in sorted(r.problems, key=lambda p: -p[0])]
    return "; ".join(msgs) if msgs else "valid"


def _trunc(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def render_table(results: list[Result], color: bool = False, details: bool = False) -> str:
    headers = ["HOST", "STATUS", "DAYS", "EXPIRES (UTC)", "ISSUER", "TLS", "CIPHER", "KEY", "NOTES"]
    rows = []
    for r in results:
        st = r.status_name
        rows.append([
            r.target,
            f"{ANSI[st]}{st}{ANSI['reset']}" if color else st,
            "-" if r.days_left is None else str(r.days_left),
            r.cert["not_after"].strftime("%Y-%m-%d") if r.cert else "-",
            _trunc(_short_issuer(r), 34),
            (r.tls_version or "-").replace("TLSv", "TLS "),
            _trunc(r.cipher or "-", 30),
            _key(r),
            _notes(r),
        ])
    vis = lambda s: len(_ANSI_RE.sub("", s))  # noqa: E731
    widths = [max(vis(h), *(vis(row[i]) for row in rows)) if rows else vis(h)
              for i, h in enumerate(headers)]
    widths[-1] = vis(headers[-1])  # last column is free-flowing

    def line(cells):
        return "  ".join(c + " " * (widths[i] - vis(c)) if i < len(cells) - 1 else c
                         for i, c in enumerate(cells)).rstrip()

    head = line(headers)
    out = [f"{ANSI['bold']}{head}{ANSI['reset']}" if color else head,
           "  ".join("-" * w for w in widths[:-1]) + "  " + "-" * 5]
    out += [line(r) for r in rows]
    if details:
        for r in results:
            if not r.cert:
                continue
            c = r.cert
            dim = (lambda s: f"{ANSI['dim']}{s}{ANSI['reset']}") if color else (lambda s: s)
            out += ["", f"{r.target}  ({r.ip or '?'}, {r.elapsed_ms} ms)",
                    dim(f"  subject   {format_name(c['subject'])}"),
                    dim(f"  issuer    {format_name(c['issuer'])}"),
                    dim(f"  SANs      {', '.join(c['san_dns'] + c['san_ip']) or '(none)'}"),
                    dim(f"  validity  {c['not_before']:%Y-%m-%d %H:%M} -> {c['not_after']:%Y-%m-%d %H:%M} UTC"),
                    dim(f"  key/sig   {_key(r)} / {c['signature_algorithm']}"),
                    dim(f"  chain     {'valid' if r.chain_valid else 'INVALID: ' + str(r.chain_error)}"),
                    dim(f"  hostname  {'match' if r.hostname_match else 'MISMATCH'}"),
                    dim(f"  sha256    {c['sha256']}")]
    return "\n".join(out)


def render_summary_line(results: list[Result]) -> str:
    counts = {k: 0 for k in ("OK", "WARN", "CRIT", "ERROR")}
    for r in results:
        counts[r.status_name] += 1
    parts = [f"{v} {k.lower()}" for k, v in counts.items() if v]
    return f"{len(results)} host(s): " + ", ".join(parts)


def render_markdown(results: list[Result]) -> str:
    def esc(s: str) -> str:
        return s.replace("|", "\\|").replace("\n", " ")
    out = ["## Cert Watch report", "",
           f"_{render_summary_line(results)} · {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC_", "",
           "| Status | Host | Days left | Expires | Issuer | TLS | Cipher | Key | Notes |",
           "|---|---|---:|---|---|---|---|---|---|"]
    for r in results:
        st = r.status_name
        out.append("| " + " | ".join(esc(x) for x in [
            f"{EMOJI[st]} {st}", f"`{r.target}`",
            "-" if r.days_left is None else str(r.days_left),
            r.cert["not_after"].strftime("%Y-%m-%d") if r.cert else "-",
            _short_issuer(r), r.tls_version or "-", r.cipher or "-", _key(r), _notes(r),
        ]) + " |")
    return "\n".join(out) + "\n"


CSV_FIELDS = ["status", "host", "port", "ip", "days_left", "not_after", "issuer", "subject",
              "san", "tls_version", "cipher", "key", "signature_algorithm", "chain_valid",
              "hostname_match", "self_signed", "sha256_fingerprint", "notes"]


def _iso_z(d: dt.datetime) -> str:
    d = d.astimezone(dt.timezone.utc)
    return f"{d.year:04d}-{d.month:02d}-{d.day:02d}T{d.hour:02d}:{d.minute:02d}:{d.second:02d}Z"


def render_csv(results: list[Result], header: bool = True) -> str:
    """One row per host, for spreadsheets and inventories."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    if header:
        w.writerow(CSV_FIELDS)
    for r in results:
        d = r.to_dict()
        c = r.cert or {}

        def b(v: Any) -> str:
            return "" if v is None else ("yes" if v else "no")
        w.writerow([
            r.status_name, r.host, r.port, d["ip"] or "",
            "" if r.days_left is None else r.days_left,
            _iso_z(c["not_after"]) if c else "",
            d["issuer"] or "", d["subject"] or "",
            " ".join(d["san_dns"] + d["san_ip"]),
            r.tls_version or "", r.cipher or "", _key(r) if c else "",
            d["signature_algorithm"] or "",
            b(r.chain_valid), b(r.hostname_match), b(r.self_signed),
            d["sha256_fingerprint"] or "", _notes(r),
        ])
    return buf.getvalue()


FAIL_ON = {"warn": WARN, "crit": CRIT, "never": None}


def exit_code_for(results: list[Result], fail_on: str = "warn") -> int:
    """Map results to an exit code according to --fail-on.

    warn  (default) 1 on any WARN, 2 on any CRIT/ERROR
    crit  0 for warnings, 2 on any CRIT/ERROR
    never always 0 (report only)
    """
    worst = overall_exit_code(results)
    threshold = FAIL_ON[fail_on]
    if threshold is None or worst < threshold:
        return OK
    return worst


def render_json(results: list[Result], warn: int, crit: int, compact: bool = False) -> str:
    """Pretty JSON, or one line per run (NDJSON) when ``compact`` (used by --watch)."""
    return json.dumps({
        "tool": "cert-watch", "version": __version__,
        "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "thresholds": {"warn_days": warn, "crit_days": crit},
        "exit_code": overall_exit_code(results),
        "summary": render_summary_line(results),
        "results": [r.to_dict() for r in results],
    }, indent=None if compact else 2, separators=(",", ":") if compact else None)


# --------------------------------------------------------------------------- #
# Webhook
# --------------------------------------------------------------------------- #


def webhook_payload(results: list[Result], limit: int = 1900) -> dict[str, Any]:
    """Discord (``content``) and Slack (``text``) compatible message."""
    bad = [r for r in results if r.status != OK]
    lines = [f"**Cert Watch** - {render_summary_line(results)}"]
    for r in sorted(bad, key=lambda r: -r.status):
        lines.append(f"{EMOJI[r.status_name]} `{r.target}` {r.status_name}: {_notes(r)}")
    msg = "\n".join(lines)
    if len(msg) > limit:
        msg = msg[: limit - 20].rsplit("\n", 1)[0] + "\n… (truncated)"
    return {"content": msg, "text": msg, "username": "Cert Watch"}


def post_webhook(url: str, payload: dict[str, Any], timeout: float = 10.0) -> tuple[bool, str]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return True, f"HTTP {resp.status}"
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code}"
    except (urllib.error.URLError, OSError) as e:
        return False, str(getattr(e, "reason", e))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def _int_range(lo: int, hi: int):
    def conv(value: str) -> int:
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise argparse.ArgumentTypeError(f"{value!r} is not a whole number") from None
        if not lo <= n <= hi:
            raise argparse.ArgumentTypeError(f"must be between {lo} and {hi} (got {n})")
        return n
    return conv


def _positive_float(value: str) -> float:
    try:
        f = float(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"{value!r} is not a number") from None
    if not f > 0 or f != f or f == float("inf"):
        raise argparse.ArgumentTypeError(f"must be greater than 0 (got {value})")
    return f


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cert_watch.py",
        description="Monitor TLS certificates and TLS configuration of hosts you run.",
        epilog="Exit codes: 0 ok, 1 warning, 2 critical or error.  "
               "Only scan hosts you own or are authorised to test.")
    p.add_argument("hosts", nargs="*", metavar="HOST[:PORT]", help="hosts to check (default port 443)")
    p.add_argument("-f", "--file", action="append", default=[], metavar="PATH",
                   help="read hosts from file (one per line, # comments); repeatable")
    p.add_argument("--warn", type=_int_range(0, 3650), default=30, metavar="DAYS", help="warn when <= DAYS left (default 30)")
    p.add_argument("--crit", type=_int_range(0, 3650), default=7, metavar="DAYS", help="critical when <= DAYS left (default 7)")
    p.add_argument("-t", "--timeout", type=_positive_float, default=10.0, metavar="SEC", help="per-connection timeout (default 10)")
    p.add_argument("-r", "--retries", type=_int_range(0, 10), default=2, metavar="N",
                   help="retries on transient network errors (default 2)")
    p.add_argument("-w", "--workers", type=_int_range(1, 256), default=10, help="concurrent checks (default 10)")
    p.add_argument("-p", "--port", type=_int_range(1, 65535), default=443, help="default port when none given (default 443)")
    p.add_argument("--cafile", metavar="PEM", help="extra CA bundle (e.g. your internal CA)")
    p.add_argument("--ignore-chain", action="store_true", help="don't treat chain verification failure as critical")
    p.add_argument("--ignore-hostname", action="store_true", help="don't treat hostname mismatch as critical")
    p.add_argument("--allow-self-signed", action="store_true", help="don't treat self-signed certs as critical")
    p.add_argument("--min-rsa-bits", type=_int_range(0, 16384), default=2048, metavar="N", help="warn below this RSA size (default 2048)")
    fmt = p.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="JSON output")
    fmt.add_argument("--markdown", action="store_true", help="Markdown table (great for $GITHUB_STEP_SUMMARY)")
    fmt.add_argument("--csv", action="store_true", help="CSV, one row per host (spreadsheets / inventories)")
    p.add_argument("-v", "--details", action="store_true", help="table mode: print per-host certificate details")
    col = p.add_mutually_exclusive_group()
    col.add_argument("--color", dest="color", action="store_const", const=True, default=None, help="force colour")
    col.add_argument("--no-color", dest="color", action="store_const", const=False, help="disable colour")
    p.add_argument("--watch", type=_positive_float, metavar="MINUTES", help="re-check every MINUTES until interrupted")
    p.add_argument("--webhook", metavar="URL", default=os.environ.get("CERT_WATCH_WEBHOOK"),
                   help="POST a summary here when anything is WARN/CRIT (env: CERT_WATCH_WEBHOOK)")
    p.add_argument("--fail-on", choices=list(FAIL_ON), default="warn",
                   help="exit non-zero on: warn (default, 1=warn 2=crit), crit (ignore warnings), never (always 0)")
    p.add_argument("-o", "--output", metavar="FILE",
                   help="also write the report (table/json/markdown/csv) to FILE")
    p.add_argument("-q", "--quiet", action="store_true", help="no output; rely on exit code")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def collect_targets(args: argparse.Namespace) -> list[tuple[str, int]]:
    specs = list(args.hosts)
    for path in args.file:
        specs.extend(read_hosts_file(path))
    seen, targets = set(), []
    for s in specs:
        t = parse_host(s, args.port)
        key = (t[0].lower(), t[1])
        if key not in seen:
            seen.add(key)
            targets.append(t)
    return targets


def run_once(args: argparse.Namespace, targets: list[tuple[str, int]], policy: Policy,
             last_signature: Any = None) -> tuple[int, Any]:
    results = check_all(targets, workers=args.workers, timeout=args.timeout,
                        cafile=args.cafile, policy=policy, retries=max(0, args.retries))
    report = None
    if not args.quiet or args.output:
        if args.json:
            report = render_json(results, args.warn, args.crit, compact=bool(args.watch)) + "\n"
        elif args.markdown:
            report = render_markdown(results) + "\n"
        elif args.csv:
            # in --watch mode only the first run prints the header row
            report = render_csv(results, header=last_signature is None or not args.watch)
        else:
            color = use_color(sys.stdout, args.color) and not args.quiet
            report = (render_table(results, color=color, details=args.details) + "\n\n"
                      + render_summary_line(results) + "\n")
        if not args.quiet:
            sys.stdout.write(report)
            sys.stdout.flush()
        if args.output:
            plain = _ANSI_RE.sub("", report)
            mode = "a" if (args.watch and last_signature is not None) else "w"
            try:
                with open(args.output, mode, encoding="utf-8", newline="") as fh:
                    fh.write(plain)
            except OSError as e:
                print(f"cert-watch: cannot write {args.output}: {e.strerror or e}", file=sys.stderr)
    signature = tuple((r.target, r.status_name, r.days_left) for r in results if r.status != OK)
    if args.webhook and signature and signature != last_signature:
        ok, info = post_webhook(args.webhook, webhook_payload(results), timeout=args.timeout)
        print(f"webhook: {'sent' if ok else 'FAILED'} ({info})", file=sys.stderr)
    return exit_code_for(results, args.fail_on), signature


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.crit > args.warn:
        parser.error("--crit must be <= --warn")
    try:
        targets = collect_targets(args)
    except (HostParseError, HostsFileError) as e:
        parser.error(str(e))
    if not targets:
        parser.error("no hosts given (pass HOST[:PORT] arguments or -f hosts.txt)")
    policy = Policy(args.warn, args.crit, args.ignore_chain, args.ignore_hostname,
                    args.allow_self_signed, args.min_rsa_bits)

    if not args.watch:
        code, _ = run_once(args, targets, policy)
        return code

    interval = max(args.watch, 0.1) * 60
    code, sig = OK, None
    try:
        while True:
            if not (args.quiet or args.json):
                print(f"== {dt.datetime.now():%Y-%m-%d %H:%M:%S} · next check in {args.watch:g} min ==")
            code, sig = run_once(args, targets, policy, sig)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nstopped.", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
