#!/usr/bin/env python3
"""Unit tests for Cert Watch. Offline: TLS handshakes are mocked.

Run:  python -m unittest -v test_cert_watch.py
"""

import datetime as dt
import io
import json
import os
import ssl
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

import cert_watch as cw

# Self-signed test certificates generated with openssl (no private keys included).
# RSA 2048, CN=test.example.com, SAN: test.example.com, *.test.example.com, IP 127.0.0.1
RSA_PEM = """-----BEGIN CERTIFICATE-----
MIIDnjCCAoagAwIBAgIUf1WO/bFwH6VfEl2rP8lxq5IETJAwDQYJKoZIhvcNAQEL
BQAwQjELMAkGA1UEBhMCVVMxGDAWBgNVBAoMD0NlcnQgV2F0Y2ggVGVzdDEZMBcG
A1UEAwwQdGVzdC5leGFtcGxlLmNvbTAeFw0yNjEyMDUwMjM0MjNaFw0zNjEyMDIw
MjM0MjNaMEIxCzAJBgNVBAYTAlVTMRgwFgYDVQQKDA9DZXJ0IFdhdGNoIFRlc3Qx
GTAXBgNVBAMMEHRlc3QuZXhhbXBsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IB
DwAwggEKAoIBAQC35x9WcMXcZ58wULlfWcvXH3uT7qUvQ1aV/76GH+PqoGXLInDY
yUvLIf66eolscyumnrsDSwbwSntGO4iJdU9gMTXPKRCjbhKPYC1jEMyMCpVaFJZq
4pjY9enkRApyAcvfaSsfH6KjKQn3uoXFPSPaqfyvjtqw75NZ9BRbPnOUq3INb2Jr
KhuHO9OmlGKdw1qOtc3a1t0QZoPiVs3ko/cGmmzMlC2amPV8r/LtKj1ImF9P2RVN
QpBblEg45/CGhCxOgxy9xb8vrBIR8rd0uSP1PqqIptwBT40kQkPZ6YaFFhYrrYtI
rRdfD14SLJdb32v6Iax8ZhOwPGdgt7HX4XTpAgMBAAGjgYswgYgwHQYDVR0OBBYE
FBiAdesrZDSlsdHoPEVldoVB1X0XMB8GA1UdIwQYMBaAFBiAdesrZDSlsdHoPEVl
doVB1X0XMA8GA1UdEwEB/wQFMAMBAf8wNQYDVR0RBC4wLIIQdGVzdC5leGFtcGxl
LmNvbYISKi50ZXN0LmV4YW1wbGUuY29thwR/AAABMA0GCSqGSIb3DQEBCwUAA4IB
AQA3mzSmO3UQyb9Gsnr9gI8VN33bgHJcqZ7KvBH+Aw5L++MDCn7P/UFxc5u6gftD
q6jBYO997QGxngMVuavlirocshzhGaeY98LDiNwzZQueqghrS/dB3SRpyhC7au6E
dyZ681ebmgNqsGycz1O0JkoN/JqLOpFBH/PB/xq5ETMyOlGB1bXHPN/U6/ALK+iS
2UxkotPOTcFumatpqr6etSACOz1LENwfqynrTx6DsUnWgJ140Al7xXfimZE2CWzv
cc1jmoQOUjSBeP0TcAPBx5l5tu0LiV1OrWs2KRc2S1lBduYUv6PD6MN67LWXoore
row35ZU7CKBBj9s12l5XILEq
-----END CERTIFICATE-----
"""
# EC P-256, CN=ec.example.org, no SAN extension (exercises the legacy CN fallback)
EC_PEM = """-----BEGIN CERTIFICATE-----
MIIBvDCCAWGgAwIBAgIUIuzJ/QdTLYYC35Iic58dRvEIVOIwCgYIKoZIzj0EAwIw
MzEYMBYGA1UECgwPQ2VydCBXYXRjaCBUZXN0MRcwFQYDVQQDDA5lYy5leGFtcGxl
Lm9yZzAeFw0yNjEyMDUwMjM0MjNaFw0zNjEyMDIwMjM0MjNaMDMxGDAWBgNVBAoM
D0NlcnQgV2F0Y2ggVGVzdDEXMBUGA1UEAwwOZWMuZXhhbXBsZS5vcmcwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAASaUfe7jDS1XE8IWkC99PkPXoykXBX9eeB6Kbjg
yB6wBaB/Lv1rAvTIzNlwVpkJQYEnD6YRaw/AjHuYosO3qoSgo1MwUTAdBgNVHQ4E
FgQUyol9D/ny+ScNFHHXJak3p1mMsFQwHwYDVR0jBBgwFoAUyol9D/ny+ScNFHHX
Jak3p1mMsFQwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEA6akn
UEq1w6/nhjaPWDr3KO5jffeNQq04EupZCY1kLpUCIQDDdJYuB1QALDHIYFnG2lSx
G90dr6rtRmxKBFkkJxMLiw==
-----END CERTIFICATE-----
"""
RSA_DER = ssl.PEM_cert_to_DER_cert(RSA_PEM)
EC_DER = ssl.PEM_cert_to_DER_cert(EC_PEM)

UTC = dt.timezone.utc
NOT_AFTER = dt.datetime(2036, 12, 2, 2, 34, 23, tzinfo=UTC)
NOW = dt.datetime(2030, 1, 1, tzinfo=UTC)  # comfortably inside the validity window


def at_days_before_expiry(days, hours=0):
    return NOT_AFTER - dt.timedelta(days=days, hours=hours)


# --------------------------------------------------------------------------- #
# Fakes for the ssl layer
# --------------------------------------------------------------------------- #

class FakeTLSSocket:
    def __init__(self, der, version="TLSv1.3", cipher=("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)):
        self._der, self._version, self._cipher = der, version, cipher

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def getpeercert(self, binary_form=False):
        return self._der

    def version(self):
        return self._version

    def cipher(self):
        return self._cipher


class FakeContext:
    """Stands in for ssl.SSLContext; ``behaviour`` is a socket or an exception."""

    def __init__(self, behaviour):
        self.behaviour = behaviour
        self.calls = []

    def wrap_socket(self, raw, server_hostname=None):
        self.calls.append(server_hostname)
        if isinstance(self.behaviour, BaseException):
            raise self.behaviour
        return self.behaviour


class FakeRaw:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def getpeername(self):
        return ("192.0.2.10", 443)


def verify_error(message):
    e = ssl.SSLCertVerificationError(1, f"[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: {message}")
    e.verify_message = message
    e.verify_code = 1
    return e


def run_check(host, verify_behaviour, probe_behaviour=None, now=NOW, policy=None, port=443):
    vctx, pctx = FakeContext(verify_behaviour), FakeContext(probe_behaviour)
    with mock.patch.object(cw.socket, "create_connection", return_value=FakeRaw()), \
            mock.patch.object(cw, "verify_context", return_value=vctx), \
            mock.patch.object(cw, "probe_context", return_value=pctx), \
            mock.patch.object(cw.time, "sleep"):
        res = cw.check_host(host, port, timeout=1, policy=policy or cw.Policy(), now=now)
    return res, vctx, pctx


# --------------------------------------------------------------------------- #
# Host parsing
# --------------------------------------------------------------------------- #

class TestParseHost(unittest.TestCase):
    def test_plain_host_default_port(self):
        self.assertEqual(cw.parse_host("example.com"), ("example.com", 443))

    def test_host_with_port(self):
        self.assertEqual(cw.parse_host("example.com:8443"), ("example.com", 8443))

    def test_custom_default_port(self):
        self.assertEqual(cw.parse_host("mail.example.com", 993), ("mail.example.com", 993))

    def test_whitespace_and_trailing_dot(self):
        self.assertEqual(cw.parse_host("  example.com.:443 "), ("example.com", 443))

    def test_ipv4(self):
        self.assertEqual(cw.parse_host("10.0.0.1:9443"), ("10.0.0.1", 9443))

    def test_ipv6_bracketed_with_port(self):
        self.assertEqual(cw.parse_host("[2001:db8::1]:8443"), ("2001:db8::1", 8443))

    def test_ipv6_bracketed_no_port(self):
        self.assertEqual(cw.parse_host("[::1]"), ("::1", 443))

    def test_ipv6_bare(self):
        self.assertEqual(cw.parse_host("2001:db8::1"), ("2001:db8::1", 443))

    def test_url_is_tolerated(self):
        self.assertEqual(cw.parse_host("https://user@example.com:8443/path?q=1"), ("example.com", 8443))

    def test_invalid_specs(self):
        for bad in ["", "   ", "example.com:", "example.com:abc", "example.com:0",
                    "example.com:70000", "[::1", "[::1]x", ":443", "not:an:ipv6:zz"]:
            with self.subTest(bad=bad):
                with self.assertRaises(cw.HostParseError):
                    cw.parse_host(bad)

    def test_hosts_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("# comment\n\nexample.com\napi.example.com:8443  # inline\n a.com b.com:444\n")
            path = fh.name
        try:
            self.assertEqual(cw.read_hosts_file(path),
                             ["example.com", "api.example.com:8443", "a.com", "b.com:444"])
        finally:
            os.unlink(path)

    def test_collect_targets_dedupes(self):
        args = cw.build_parser().parse_args(["Example.com", "example.com:443", "example.com:8443"])
        self.assertEqual(cw.collect_targets(args), [("Example.com", 443), ("example.com", 8443)])


# --------------------------------------------------------------------------- #
# Date math and thresholds
# --------------------------------------------------------------------------- #

class TestDateMath(unittest.TestCase):
    def test_days_until_whole_days(self):
        self.assertEqual(cw.days_until(NOT_AFTER, at_days_before_expiry(30)), 30)

    def test_days_until_floors_partial_days(self):
        self.assertEqual(cw.days_until(NOT_AFTER, at_days_before_expiry(29, hours=23)), 29)
        self.assertEqual(cw.days_until(NOT_AFTER, NOT_AFTER - dt.timedelta(hours=1)), 0)

    def test_days_until_negative_after_expiry(self):
        self.assertEqual(cw.days_until(NOT_AFTER, NOT_AFTER + dt.timedelta(hours=1)), -1)
        self.assertEqual(cw.days_until(NOT_AFTER, NOT_AFTER + dt.timedelta(days=10)), -10)

    def test_utctime_and_generalizedtime(self):
        self.assertEqual(cw._time(0x17, b"491231235959Z"), dt.datetime(2049, 12, 31, 23, 59, 59, tzinfo=UTC))
        self.assertEqual(cw._time(0x17, b"500101000000Z"), dt.datetime(1950, 1, 1, tzinfo=UTC))
        self.assertEqual(cw._time(0x18, b"20510101120000Z"), dt.datetime(2051, 1, 1, 12, tzinfo=UTC))


class TestThresholds(unittest.TestCase):
    def test_classify_days(self):
        cases = [(365, cw.OK), (31, cw.OK), (30, cw.WARN), (8, cw.WARN),
                 (7, cw.CRIT), (0, cw.CRIT), (-1, cw.CRIT)]
        for days, expected in cases:
            with self.subTest(days=days):
                self.assertEqual(cw.classify_days(days, 30, 7), expected)

    def test_custom_thresholds(self):
        self.assertEqual(cw.classify_days(45, 60, 14), cw.WARN)
        self.assertEqual(cw.classify_days(14, 60, 14), cw.CRIT)
        self.assertEqual(cw.classify_days(61, 60, 14), cw.OK)

    def test_evaluate_uses_policy(self):
        for days, expected in [(100, "OK"), (20, "WARN"), (5, "CRIT")]:
            with self.subTest(days=days):
                res, _, _ = run_check("test.example.com", FakeTLSSocket(RSA_DER),
                                      now=at_days_before_expiry(days),
                                      policy=cw.Policy(allow_self_signed=True))
                self.assertEqual(res.status_name, expected)
                self.assertEqual(res.days_left, days)

    def test_exit_code_is_worst_status(self):
        r = [cw.Result("a", 443, status=cw.OK), cw.Result("b", 443, status=cw.WARN)]
        self.assertEqual(cw.overall_exit_code(r), 1)
        r.append(cw.Result("c", 443, status=cw.CRIT))
        self.assertEqual(cw.overall_exit_code(r), 2)
        self.assertEqual(cw.overall_exit_code([]), 0)


# --------------------------------------------------------------------------- #
# Certificate parsing and hostname matching
# --------------------------------------------------------------------------- #

class TestCertificateParsing(unittest.TestCase):
    def test_rsa_cert(self):
        c = cw.parse_certificate(RSA_DER)
        self.assertEqual(cw.name_get(c["subject"], "CN"), "test.example.com")
        self.assertEqual(cw.name_get(c["issuer"], "O"), "Cert Watch Test")
        self.assertEqual(c["san_dns"], ["test.example.com", "*.test.example.com"])
        self.assertEqual(c["san_ip"], ["127.0.0.1"])
        self.assertEqual((c["key_type"], c["key_bits"]), ("RSA", 2048))
        self.assertEqual(c["signature_algorithm"], "sha256WithRSA")
        self.assertEqual(c["not_after"], NOT_AFTER)
        self.assertTrue(c["self_issued"])
        self.assertTrue(c["is_ca"])
        self.assertEqual(c["sha256"][:11], "B247FBDE3CA")

    def test_ec_cert(self):
        c = cw.parse_certificate(EC_DER)
        self.assertEqual((c["key_type"], c["key_bits"]), ("EC P-256", 256))
        self.assertEqual(c["signature_algorithm"], "ecdsa-with-SHA256")
        self.assertEqual(c["san_dns"], [])

    def test_garbage_raises(self):
        with self.assertRaises((cw.DERError, IndexError, ValueError)):
            cw.parse_certificate(b"\x04\x03abc")


class TestHostnameMatching(unittest.TestCase):
    def setUp(self):
        self.rsa = cw.parse_certificate(RSA_DER)
        self.ec = cw.parse_certificate(EC_DER)

    def test_exact_and_wildcard(self):
        self.assertTrue(cw.hostname_matches("test.example.com", self.rsa))
        self.assertTrue(cw.hostname_matches("TEST.Example.com.", self.rsa))
        self.assertTrue(cw.hostname_matches("api.test.example.com", self.rsa))

    def test_wildcard_does_not_span_labels(self):
        self.assertFalse(cw.hostname_matches("a.b.test.example.com", self.rsa))
        self.assertFalse(cw.hostname_matches("example.com", self.rsa))
        self.assertFalse(cw.hostname_matches("evil.com", self.rsa))

    def test_ip_san(self):
        self.assertTrue(cw.hostname_matches("127.0.0.1", self.rsa))
        self.assertFalse(cw.hostname_matches("127.0.0.2", self.rsa))

    def test_cn_fallback_without_san(self):
        self.assertTrue(cw.hostname_matches("ec.example.org", self.ec))
        self.assertFalse(cw.hostname_matches("www.ec.example.org", self.ec))

    def test_wildcard_rules(self):
        self.assertFalse(cw.dns_name_matches("*.com", "example.com"))
        self.assertFalse(cw.dns_name_matches("f*.example.com", "foo.example.com"))
        self.assertFalse(cw.dns_name_matches("*.*.example.com", "a.b.example.com"))


# --------------------------------------------------------------------------- #
# Full check flow with mocked ssl results
# --------------------------------------------------------------------------- #

class TestCheckHostMocked(unittest.TestCase):
    def test_healthy_cert_with_trusted_chain(self):
        policy = cw.Policy(allow_self_signed=True)  # our test cert is self-issued
        res, vctx, pctx = run_check("test.example.com", FakeTLSSocket(RSA_DER), policy=policy)
        self.assertEqual(res.status_name, "OK")
        self.assertTrue(res.chain_valid)
        self.assertTrue(res.hostname_match)
        self.assertEqual(res.tls_version, "TLSv1.3")
        self.assertEqual(res.cipher, "TLS_AES_256_GCM_SHA384")
        self.assertEqual(res.ip, "192.0.2.10")
        self.assertEqual(vctx.calls, ["test.example.com"])  # SNI sent
        self.assertEqual(pctx.calls, [])                     # no fallback needed

    def test_self_signed_is_critical(self):
        res, _, pctx = run_check("test.example.com", verify_error("self-signed certificate"),
                                 FakeTLSSocket(RSA_DER, "TLSv1.2"))
        self.assertEqual(res.status_name, "CRIT")
        self.assertTrue(res.self_signed)
        self.assertFalse(res.chain_valid)
        self.assertEqual(pctx.calls, ["test.example.com"])
        self.assertEqual([m for _, m in res.problems], ["self-signed certificate"])

    def test_expired(self):
        res, _, _ = run_check("test.example.com", verify_error("certificate has expired"),
                              FakeTLSSocket(RSA_DER), now=NOT_AFTER + dt.timedelta(days=3),
                              policy=cw.Policy(allow_self_signed=True))
        self.assertEqual(res.status_name, "CRIT")
        self.assertEqual(res.days_left, -3)
        self.assertIn("expired 3 day(s) ago", res.problems[0][1])

    def test_hostname_mismatch(self):
        res, _, _ = run_check("other.example.net", FakeTLSSocket(RSA_DER),
                              policy=cw.Policy(allow_self_signed=True))
        self.assertFalse(res.hostname_match)
        self.assertEqual(res.status_name, "CRIT")
        res2, _, _ = run_check("other.example.net", FakeTLSSocket(RSA_DER),
                               policy=cw.Policy(allow_self_signed=True, ignore_hostname=True))
        self.assertEqual(res2.status_name, "OK")

    def test_untrusted_chain_and_ignore_flag(self):
        err = verify_error("unable to get local issuer certificate")
        res, _, _ = run_check("ec.example.org", err, FakeTLSSocket(EC_DER))
        self.assertEqual(res.status_name, "CRIT")
        self.assertTrue(any("chain verification failed: unable to get local issuer" in m
                            for _, m in res.problems))
        res2, _, _ = run_check("ec.example.org", err, FakeTLSSocket(EC_DER),
                               policy=cw.Policy(allow_self_signed=True, ignore_chain=True))
        self.assertEqual(res2.status_name, "OK")

    def test_legacy_tls_warns(self):
        sock = FakeTLSSocket(RSA_DER, "TLSv1.1", ("AES128-SHA", "TLSv1.0", 128))
        res, _, _ = run_check("test.example.com", sock, policy=cw.Policy(allow_self_signed=True))
        self.assertEqual(res.status_name, "WARN")
        self.assertIn("legacy protocol TLSv1.1", res.problems[0][1])

    def test_weak_rsa_key_threshold(self):
        res, _, _ = run_check("test.example.com", FakeTLSSocket(RSA_DER),
                              policy=cw.Policy(allow_self_signed=True, min_rsa_bits=3072))
        self.assertEqual(res.status_name, "WARN")

    def test_ip_target_sends_no_sni(self):
        res, vctx, _ = run_check("127.0.0.1", FakeTLSSocket(RSA_DER),
                                 policy=cw.Policy(allow_self_signed=True))
        self.assertEqual(vctx.calls, [None])
        self.assertTrue(res.hostname_match)

    def test_connection_errors(self):
        cases = [(ConnectionRefusedError(), "connection refused"),
                 (cw.socket.gaierror(-2, "Name or service not known"), "DNS lookup failed"),
                 (cw.socket.timeout(), "timed out")]
        for exc, text in cases:
            with self.subTest(exc=type(exc).__name__):
                with mock.patch.object(cw.socket, "create_connection", side_effect=exc), \
                        mock.patch.object(cw.time, "sleep"):
                    res = cw.check_host("down.example.com", 443, timeout=1, now=NOW)
                self.assertEqual(res.status_name, "ERROR")
                self.assertEqual(res.status, cw.CRIT)
                self.assertIn(text, res.error)

    def test_transient_reset_is_retried(self):
        raws = [ConnectionResetError(104, "reset"), FakeRaw()]
        with mock.patch.object(cw.socket, "create_connection", side_effect=raws) as cc, \
                mock.patch.object(cw, "verify_context", return_value=FakeContext(FakeTLSSocket(RSA_DER))), \
                mock.patch.object(cw.time, "sleep"):
            res = cw.check_host("test.example.com", 443, timeout=1, now=NOW,
                                policy=cw.Policy(allow_self_signed=True))
        self.assertEqual(cc.call_count, 2)
        self.assertEqual(res.status_name, "OK")

    def test_check_all_preserves_order(self):
        targets = [("a.example", 443), ("b.example", 443), ("c.example", 443)]
        fake = lambda h, p, **kw: cw.Result(h, p)  # noqa: E731
        with mock.patch.object(cw, "check_host", side_effect=fake):
            out = cw.check_all(targets, workers=3)
        self.assertEqual([r.host for r in out], ["a.example", "b.example", "c.example"])


# --------------------------------------------------------------------------- #
# Output, webhook and CLI
# --------------------------------------------------------------------------- #

class TestOutput(unittest.TestCase):
    def setUp(self):
        self.ok, _, _ = run_check("test.example.com", FakeTLSSocket(RSA_DER),
                                  policy=cw.Policy(allow_self_signed=True))
        self.bad, _, _ = run_check("other.example.net", FakeTLSSocket(RSA_DER), now=at_days_before_expiry(3),
                                   policy=cw.Policy(allow_self_signed=True))
        self.results = [self.ok, self.bad]

    def test_table(self):
        out = cw.render_table(self.results, color=False, details=True)
        self.assertIn("test.example.com:443", out)
        self.assertIn("expires in 3 day(s)", out)
        self.assertIn("subject   C=US, O=Cert Watch Test, CN=test.example.com", out)
        self.assertNotIn("\033[", out)
        self.assertIn("\033[", cw.render_table(self.results, color=True))

    def test_json(self):
        data = json.loads(cw.render_json(self.results, 30, 7))
        self.assertEqual(data["exit_code"], 2)
        r0 = data["results"][0]
        self.assertEqual(r0["status"], "OK")
        self.assertEqual(r0["key_type"], "RSA")
        self.assertEqual(r0["not_after"], "2036-12-02T02:34:23+00:00")
        self.assertEqual(data["results"][1]["problems"][0]["severity"], "CRIT")

    def test_markdown(self):
        md = cw.render_markdown(self.results)
        self.assertIn("| Status | Host |", md)
        self.assertIn("`other.example.net:443`", md)

    def test_webhook_payload(self):
        p = cw.webhook_payload(self.results)
        self.assertEqual(p["content"], p["text"])
        self.assertIn("other.example.net:443", p["content"])
        self.assertNotIn("test.example.com:443", p["content"])  # only problems listed
        long = cw.webhook_payload([self.bad] * 200)
        self.assertLessEqual(len(long["content"]), 1900)

    def test_post_webhook(self):
        resp = mock.MagicMock()
        resp.__enter__.return_value.status = 204
        with mock.patch.object(cw.urllib.request, "urlopen", return_value=resp) as uo:
            ok, info = cw.post_webhook("https://hooks.example/x", {"content": "hi"})
        self.assertTrue(ok)
        req = uo.call_args[0][0]
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(json.loads(req.data), {"content": "hi"})


class TestCLI(unittest.TestCase):
    def _main(self, argv, results):
        buf = io.StringIO()
        with mock.patch.object(cw, "check_all", return_value=results), redirect_stdout(buf):
            code = cw.main(argv)
        return code, buf.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self._main(["x.example", "--no-color"], [cw.Result("x.example", 443)])[0], 0)
        self.assertEqual(self._main(["x.example", "-q"], [cw.Result("x.example", 443, status=cw.WARN)])[0], 1)
        err = cw.Result("x.example", 443, status=cw.CRIT, error="connection refused")
        code, out = self._main(["x.example", "--json"], [err])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["results"][0]["status"], "ERROR")

    def test_webhook_only_on_problems(self):
        with mock.patch.object(cw, "post_webhook", return_value=(True, "HTTP 204")) as pw, \
                mock.patch("sys.stderr", new_callable=io.StringIO):
            self._main(["x.example", "-q", "--webhook", "https://h"], [cw.Result("x.example", 443)])
            pw.assert_not_called()
            self._main(["x.example", "-q", "--webhook", "https://h"],
                       [cw.Result("x.example", 443, status=cw.WARN)])
            pw.assert_called_once()

    def test_bad_args(self):
        with mock.patch("sys.stderr", new_callable=io.StringIO):
            for argv in [[], ["x.example", "--warn", "5", "--crit", "10"], ["bad:port:"]]:
                with self.subTest(argv=argv), self.assertRaises(SystemExit) as cm:
                    cw.main(argv)
                self.assertEqual(cm.exception.code, 2)


class TestV11(unittest.TestCase):
    def _main(self, argv, results):
        buf = io.StringIO()
        with mock.patch.object(cw, "check_all", return_value=results), redirect_stdout(buf):
            code = cw.main(argv)
        return code, buf.getvalue()

    def test_arg_validation(self):
        bad = [["x.example", "-p", "0"], ["x.example", "-p", "70000"], ["x.example", "-t", "0"],
               ["x.example", "-t", "-2"], ["x.example", "-w", "0"], ["x.example", "--warn", "-1"],
               ["x.example", "--crit", "-1"], ["x.example", "--watch", "0"], ["x.example", "-r", "-1"],
               ["x.example", "-t", "nan"]]
        with mock.patch("sys.stderr", new_callable=io.StringIO):
            for argv in bad:
                with self.subTest(argv=argv), self.assertRaises(SystemExit) as cm:
                    cw.main(argv)
                self.assertEqual(cm.exception.code, 2)

    def test_missing_hosts_file_is_friendly(self):
        err = io.StringIO()
        with mock.patch("sys.stderr", err), self.assertRaises(SystemExit) as cm:
            cw.main(["-f", "/definitely/not/here.txt"])
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("hosts file not found", err.getvalue())
        self.assertNotIn("Errno", err.getvalue())
        with self.assertRaises(cw.HostsFileError):
            cw.read_hosts_file(tempfile.gettempdir())

    def test_fail_on(self):
        warn = [cw.Result("x.example", 443, status=cw.WARN)]
        crit = [cw.Result("x.example", 443, status=cw.CRIT, error="refused")]
        self.assertEqual(self._main(["x.example", "-q"], warn)[0], 1)
        self.assertEqual(self._main(["x.example", "-q", "--fail-on", "crit"], warn)[0], 0)
        self.assertEqual(self._main(["x.example", "-q", "--fail-on", "crit"], crit)[0], 2)
        self.assertEqual(self._main(["x.example", "-q", "--fail-on", "never"], crit)[0], 0)
        self.assertEqual(cw.exit_code_for([], "warn"), 0)

    def test_csv(self):
        import csv as _csv
        ok, _, _ = run_check("test.example.com", FakeTLSSocket(RSA_DER),
                             policy=cw.Policy(allow_self_signed=True))
        err = cw.Result("down.example", 8443, status=cw.CRIT, error="connection refused")
        code, out = self._main(["x.example", "--csv"], [ok, err])
        rows = list(_csv.DictReader(io.StringIO(out)))
        self.assertEqual(code, 2)
        self.assertEqual(rows[0]["status"], "OK")
        self.assertEqual(rows[0]["host"], "test.example.com")
        self.assertEqual(rows[0]["key"], "RSA 2048")
        self.assertRegex(rows[0]["not_after"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(rows[1]["status"], "ERROR")
        self.assertEqual(rows[1]["port"], "8443")
        self.assertEqual(rows[1]["notes"], "connection refused")
        self.assertEqual(list(rows[0].keys()), cw.CSV_FIELDS)

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "report.md")
            code, out = self._main(["x.example", "--markdown", "-q", "-o", path],
                                   [cw.Result("x.example", 443)])
            self.assertEqual(out, "")
            with open(path, encoding="utf-8") as fh:
                self.assertIn("## Cert Watch report", fh.read())


if __name__ == "__main__":
    unittest.main(verbosity=2)
