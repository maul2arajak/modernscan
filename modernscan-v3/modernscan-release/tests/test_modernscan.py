import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modernscan as ms  # noqa: E402

SPA = (b"<html><head><script src='https://cdn.example.net/lib.js'></script></head>"
       b"<body>single page app " + b"x" * 400 + b"</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, extra=()):
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(204, b"", [("Allow", "GET, POST, TRACE")])

    def do_GET(self):
        if self.path == "/.env":
            return self._send(200, b"DB_PASSWORD=hunter2\nAPP_KEY=abc123\n")
        if self.path == "/forbidden":
            return self._send(403, b"no")
        if self.path == "/":
            origin = self.headers.get("Origin", "")
            hdrs = [("Server", "nginx/1.18.0"), ("X-Powered-By", "PHP/7.4"),
                    ("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
            self.send_response(200)
            for k, v in hdrs:
                self.send_header(k, v)
            self.send_header("Set-Cookie", "sessionid=abc; Path=/")
            self.send_header("Set-Cookie", "pref=1; Path=/; HttpOnly; SameSite=Lax")
            self.send_header("Content-Length", str(len(SPA)))
            self.end_headers()
            self.wfile.write(SPA)
            return
        # SPA catch-all: 200 untuk semua path lain (soft-404)
        self._send(200, SPA)


class BuiltinTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def details(self, res):
        return [f["detail"] for f in res["findings"]]

    def test_http_error_does_not_crash(self):
        r = ms.fetch_url(self.base + "/forbidden")
        self.assertEqual(r.status, 403)

    def test_headers_and_both_cookies_seen(self):
        res = ms.check_http_basics("127.0.0.1", self.base)
        d = " | ".join(self.details(res))
        self.assertEqual(res["status"], "OK")
        self.assertIn("sessionid", d)          # cookie pertama
        self.assertIn("SRI", d)                # script eksternal tanpa integrity
        self.assertIn("Versi server terungkap", d)
        self.assertNotIn("Strict-Transport-Security", d)  # HTTP biasa: HSTS tidak relevan
        sev = {f["detail"]: f["severity"] for f in res["findings"]}
        self.assertEqual(sev["Cookie 'sessionid' lemah: No HttpOnly, No SameSite"], "MEDIUM")

    def test_no_false_positive_tech(self):
        res = ms.check_http_basics("127.0.0.1", self.base)
        self.assertNotIn("React", res["output"])
        self.assertNotIn("Next.js", res["output"])

    def test_paths_soft404_and_real_env(self):
        res = ms.check_sensitive_paths(self.base)
        d = " | ".join(self.details(res))
        self.assertIn("/.env", d)
        self.assertNotIn("/.git/HEAD", d)       # SPA 200 bukan kebocoran
        self.assertNotIn("/phpinfo.php", d)
        crit = [f for f in res["findings"] if "/.env" in f["detail"]][0]
        self.assertEqual(crit["severity"], "CRITICAL")

    def test_cors_reflection_with_credentials_is_high(self):
        res = ms.check_cors_methods(self.base)
        self.assertTrue(any(f["severity"] == "HIGH" for f in res["findings"]))
        self.assertTrue(any("TRACE" in f["detail"] for f in res["findings"]))

    def test_ssl_skipped_for_http(self):
        res = ms.check_ssl_tls("127.0.0.1", 80, "http")
        self.assertEqual(res["status"], "SKIPPED")
        self.assertEqual(res["findings"][0]["severity"], "MEDIUM")

    def test_cli_end_to_end_and_gate(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(SystemExit) as cm:
                ms.main([self.base, "--builtin-only", "--no-dns", "--format", "json",
                         "--reports-dir", td, "--fail-on", "HIGH"])
            self.assertEqual(cm.exception.code, 1)
            with open(os.path.join(td, os.listdir(td)[0])) as fh:
                data = json.load(fh)
            self.assertGreater(data["summary"]["total_findings"], 0)

    def test_unreachable_target_fails_gate_with_2(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(SystemExit) as cm:
                ms.main(["http://127.0.0.1:1", "--builtin-only", "--no-dns", "--format", "json",
                         "--timeout", "2", "--reports-dir", td, "--fail-on", "HIGH"])
            self.assertEqual(cm.exception.code, 2)


class ParserTests(unittest.TestCase):
    def test_sqlmap_no_false_positive(self):
        out = "[INFO] testing for SQL injection on GET parameter 'id'\n[WARNING] GET parameter 'id' does not seem to be injectable"
        self.assertEqual(ms.parse_sqlmap(out), [])

    def test_sqlmap_detects(self):
        out = "sqlmap identified the following injection point(s)\nParameter: id (GET)\n    Type: boolean-based blind"
        f = ms.parse_sqlmap(out)
        self.assertEqual(f[0]["severity"], "CRITICAL")
        self.assertIn("id (GET)", f[0]["detail"])

    def test_nmap_risky_ports(self):
        out = "PORT     STATE SERVICE\n22/tcp   open  ssh\n80/tcp   open  http\n6379/tcp open  redis\n"
        f = ms.parse_nmap(out)
        self.assertEqual(len(f), 1)
        self.assertIn("6379", f[0]["detail"])

    def test_nuclei(self):
        line = json.dumps({"template-id": "exposed-panel", "matched-at": "http://x/admin",
                           "info": {"name": "Panel", "severity": "high"}})
        f = ms.parse_nuclei("noise\n" + line)
        self.assertEqual(f[0]["severity"], "HIGH")

    def test_trivy(self):
        out = json.dumps({"Results": [{"Target": "package-lock.json", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "PkgName": "lodash", "InstalledVersion": "4.0.0",
             "FixedVersion": "4.17.21", "Severity": "CRITICAL"}]}]})
        f = ms.parse_trivy(out)
        self.assertEqual(f[0]["severity"], "CRITICAL")
        self.assertIn("4.17.21", f[0]["fix"])

    def test_semgrep(self):
        out = json.dumps({"results": [{"check_id": "a.b.sql-injection", "path": "app.py",
                                       "start": {"line": 7}, "extra": {"severity": "ERROR", "message": "bad"}}]})
        self.assertEqual(ms.parse_semgrep(out)[0]["severity"], "HIGH")

    def test_gitleaks_does_not_leak_secret_value(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as t:
            json.dump([{"RuleID": "aws-key", "File": ".env", "StartLine": 3, "Secret": "AKIASECRET"}], t)
        f = ms.parse_gitleaks_file(t.name)
        os.unlink(t.name)
        self.assertNotIn("AKIASECRET", json.dumps(f))

    def test_registrable_domain(self):
        self.assertEqual(ms.registrable_domain("www.contoh.co.id"), "contoh.co.id")
        self.assertEqual(ms.registrable_domain("a.b.example.com"), "example.com")
        self.assertIsNone(ms.registrable_domain("127.0.0.1"))

    def test_normalize_target_strips_credentials(self):
        h, base, scheme, port = ms.normalize_target("user:pw@example.com:8443/path")
        self.assertEqual((h, scheme, port), ("example.com", "https", 8443))
        self.assertNotIn("pw", base)


if __name__ == "__main__":
    unittest.main()
