import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import modernscan as ms  # noqa: E402

BURP_XML = """<?xml version="1.0"?>
<!DOCTYPE issues [
<!ELEMENT issues (issue*)>
<!ATTLIST issues burpVersion CDATA "">
<!ELEMENT issue (serialNumber, type, name, host, path, location, severity, confidence, issueBackground?, remediationBackground?, issueDetail?)>
<!ELEMENT name (#PCDATA)>
]>
<issues burpVersion="2024.1">
  <issue>
    <serialNumber>1</serialNumber><type>1</type>
    <name>Cross-site scripting (reflected)</name>
    <host ip="1.2.3.4">https://contoh.com</host>
    <path><![CDATA[/search]]></path><location><![CDATA[/search [q parameter]]]></location>
    <severity>High</severity><confidence>Certain</confidence>
    <remediationBackground><![CDATA[<p>Encode <b>output</b> sesuai konteks &amp; validasi input.</p>]]></remediationBackground>
  </issue>
  <issue>
    <serialNumber>2</serialNumber><type>2</type><name>Strict transport security not enforced</name>
    <host ip="1.2.3.4">https://contoh.com</host><path><![CDATA[/]]></path><location><![CDATA[/]]></location>
    <severity>Information</severity><confidence>Certain</confidence>
  </issue>
</issues>"""


class BurpMock(BaseHTTPRequestHandler):
    calls = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        BurpMock.calls.append(("POST", self.path, json.loads(self.rfile.read(n))))
        self.send_response(201)
        self.send_header("Location", "42")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        BurpMock.calls.append(("GET", self.path, None))
        body = json.dumps({"scan_status": "succeeded", "issue_events": [
            {"type": "issue_found", "issue": {"name": "SQL injection", "severity": "high", "origin": "https://x",
                                               "path": "/item", "remediation_background": "<p>Gunakan <i>prepared statement</i></p>"}},
            {"type": "issue_found", "issue": {"name": "Cookie without HttpOnly", "severity": "low",
                                               "origin": "https://x", "path": "/"}},
        ]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ProxyRecorder(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        ProxyRecorder.seen.append(self.path)
        body = b"<html>via proxy</html>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class BurpTests(unittest.TestCase):
    def write(self, text):
        f = tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False)
        f.write(text)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_burp_xml_import(self):
        res = ms.import_burp_report(self.write(BURP_XML))
        self.assertEqual(res["status"], "OK")
        self.assertEqual(len(res["findings"]), 2)
        high = [f for f in res["findings"] if f["severity"] == "HIGH"][0]
        self.assertIn("/search", high["detail"])
        self.assertNotIn("<b>", high["fix"])          # HTML dibersihkan
        self.assertIn("&", high["fix"])
        self.assertEqual([f for f in res["findings"] if f["severity"] == "INFO"][0]["detail"].startswith("[Burp]"), True)

    def test_burp_xml_rejects_entities(self):
        evil = '<?xml version="1.0"?><!DOCTYPE issues [<!ENTITY a "aaaa">]><issues><issue><name>&a;</name></issue></issues>'
        res = ms.import_burp_report(self.write(evil))
        self.assertEqual(res["status"], "ERROR")
        self.assertIn("ENTITY", res["output"])

    def test_burp_xml_missing_file(self):
        self.assertEqual(ms.import_burp_report("/tidak/ada.xml")["status"], "ERROR")

    def test_burp_rest_api_flow(self):
        BurpMock.calls.clear()
        srv = serve(BurpMock)
        try:
            res = ms.run_burp_scan(f"http://127.0.0.1:{srv.server_port}", "KUNCI", "https://x", timeout=10, poll=0.05)
        finally:
            srv.shutdown(); srv.server_close()
        self.assertEqual(res["status"], "OK")
        self.assertEqual(sorted(f["severity"] for f in res["findings"]), ["HIGH", "LOW"])
        post = BurpMock.calls[0]
        self.assertEqual(post[1], "/KUNCI/v0.1/scan")
        self.assertEqual(post[2]["urls"], ["https://x"])
        self.assertEqual(post[2]["scope"]["include"][0]["rule"], "https://x")  # scan dibatasi pada target
        self.assertIn("prepared statement", [f for f in res["findings"] if f["severity"] == "HIGH"][0]["fix"])

    def test_burp_rest_api_unreachable(self):
        res = ms.run_burp_scan("http://127.0.0.1:1", None, "https://x", timeout=2, poll=0.05)
        self.assertEqual(res["status"], "ERROR")
        self.assertIn("REST API", res["output"])

    def test_proxy_routes_builtin_requests(self):
        ProxyRecorder.seen.clear()
        srv = serve(ProxyRecorder)
        old = ms.CONFIG["proxy"]
        ms.CONFIG["proxy"] = f"http://127.0.0.1:{srv.server_port}"
        try:
            r = ms.fetch_url("http://target.invalid/halo")   # host tidak ada: hanya bisa sampai lewat proxy
        finally:
            ms.CONFIG["proxy"] = old
            srv.shutdown(); srv.server_close()
        self.assertEqual(r.status, 200)
        self.assertIn("http://target.invalid/halo", ProxyRecorder.seen)


class ParserTests(unittest.TestCase):
    def test_sslscan(self):
        out = ("SSLv3     disabled\nTLSv1.0   enabled\nTLSv1.1   disabled\nTLSv1.2   enabled\n"
               "TLSv1.2 not vulnerable to heartbleed\nAccepted  TLSv1.2  128 bits  ECDHE-RSA-RC4-SHA\n"
               "Compression enabled (CRIME)\n")
        f = ms.parse_sslscan(out)
        d = " | ".join(x["detail"] for x in f)
        self.assertIn("TLSv1.0", d)
        self.assertNotIn("Heartbleed", d)          # "not vulnerable" tidak boleh terhitung
        self.assertIn("RC4", d)
        self.assertIn("CRIME", d)

    def test_sslscan_heartbleed(self):
        f = ms.parse_sslscan("TLSv1.2 vulnerable to heartbleed\n")
        self.assertEqual(f[0]["severity"], "CRITICAL")

    def test_subfinder(self):
        f = ms.parse_subfinder("a.contoh.com\nb.contoh.com\n[INF] noise\n")
        self.assertEqual(f[0]["severity"], "INFO")
        self.assertIn("2 subdomain", f[0]["detail"])

    def test_wpscan(self):
        data = {"version": {"number": "5.0", "status": "insecure", "vulnerabilities": [{"title": "XSS"}]},
                "plugins": {"akismet": {"version": {"number": "1.0"}, "outdated": True,
                                        "vulnerabilities": [{"title": "SQLi", "fixed_in": "2.0"}]}},
                "users": {"admin": {}}}
        f = ms.parse_wpscan(json.dumps(data))
        d = " | ".join(x["detail"] for x in f)
        self.assertIn("akismet", d)
        self.assertIn("admin", d)
        self.assertTrue(any("2.0" in x["fix"] for x in f))

    def test_nmap_vuln(self):
        out = ("| http-vuln-cve2017-5638: \n|   VULNERABLE:\n|   Apache Struts RCE\n|     State: VULNERABLE\n"
               "|     IDs:  CVE:CVE-2017-5638\n")
        f = ms.parse_nmap_vuln(out)
        self.assertIn("CVE-2017-5638", f[0]["detail"])

    def test_dnsrecon(self):
        self.assertEqual(ms.parse_dnsrecon("[+] Zone Transfer was successful!!")[0]["severity"], "HIGH")
        self.assertEqual(ms.parse_dnsrecon("nothing"), [])

    def test_zap(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as t:
            json.dump({"site": [{"@name": "https://x", "alerts": [
                {"name": "Missing Anti-clickjacking Header", "riskcode": "2", "solution": "<p>Set X-Frame-Options</p>",
                 "instances": [{"uri": "https://x/"}, {"uri": "https://x/a"}]}]}]}, t)
        f = ms.parse_zap_file(t.name)
        os.unlink(t.name)
        self.assertEqual(f[0]["severity"], "MEDIUM")
        self.assertIn("+1 lokasi", f[0]["detail"])
        self.assertEqual(f[0]["fix"], "Set X-Frame-Options")


class GuideAndFlowTests(unittest.TestCase):
    def test_guide_selection(self):
        findings = [ms.mk("MEDIUM", "m", "Header keamanan hilang: Content-Security-Policy"),
                    ms.mk("MEDIUM", "m", "Cookie 'sessionid' lemah: No HttpOnly"),
                    ms.mk("CRITICAL", "m", "File/endpoint sensitif terbuka (HTTP 200): /.env - x"),
                    ms.mk("HIGH", "m", "SQL Injection terkonfirmasi oleh sqlmap")]
        keys = ms.guide_keys(findings)
        self.assertEqual(set(keys), {"headers", "cookies", "files", "sqli"})
        md = "\n".join(ms.render_guide_md(findings))
        self.assertIn("add_header Strict-Transport-Security", md)
        self.assertIn("rotasi", md.lower())
        self.assertIn("<pre>", ms.render_guide_html(findings))
        self.assertEqual(ms.render_guide_md([]), [])

    def test_all_guide_entries_well_formed(self):
        for key, (title, note, blocks) in ms.GUIDE.items():
            self.assertTrue(title and note and blocks, key)
            for label, lang, code in blocks:
                self.assertTrue(label and lang and code.strip(), key)
        for key, _rx in ms.GUIDE_RULES:
            self.assertIn(key, ms.GUIDE)

    def test_intrusive_modules_gated_without_authorized(self):
        args = ms.parse_args(["https://contoh.com", "--mode", "full"])
        tasks = dict(ms.build_external_tasks(args, "contoh.com", "https://contoh.com", "https", 443, {}, {"WordPress"}))
        for key in ("nikto", "ffuf", "nuclei", "sqlmap", "wpscan", "nmap-vuln", "dnsrecon", "zap"):
            self.assertIn(key, tasks, key)
            res = tasks[key]()
            self.assertEqual(res["status"], "SKIPPED", key)
            self.assertIn("--authorized", res["output"], key)

    def test_wpscan_only_when_wordpress_detected(self):
        args = ms.parse_args(["https://contoh.com", "--mode", "web", "--authorized"])
        no_wp = dict(ms.build_external_tasks(args, "contoh.com", "https://contoh.com", "https", 443, {}, set()))
        wp = dict(ms.build_external_tasks(args, "contoh.com", "https://contoh.com", "https", 443, {}, {"WordPress"}))
        self.assertNotIn("wpscan", no_wp)
        self.assertIn("wpscan", wp)

    def test_burp_api_task_requires_flag_and_authorization(self):
        args = ms.parse_args(["https://contoh.com", "--burp-api", "http://127.0.0.1:1337"])
        tasks = dict(ms.build_external_tasks(args, "contoh.com", "https://contoh.com", "https", 443, {}, set()))
        self.assertEqual(tasks["burp-api"]()["status"], "SKIPPED")

    def test_proxy_validation(self):
        with self.assertRaises(SystemExit):
            ms.parse_args(["contoh.com", "--proxy", "bukan-url"])

    def test_multi_target_and_offline_import(self):
        with tempfile.TemporaryDirectory() as td:
            lst = os.path.join(td, "t.txt")
            with open(lst, "w") as f:
                f.write("# komentar\nhttp://127.0.0.1:1\nhttp://127.0.0.1:1\nhttp://127.0.0.1:2\n")
            xml = os.path.join(td, "burp.xml")
            with open(xml, "w") as f:
                f.write(BURP_XML)
            with self.assertRaises(SystemExit) as cm:
                ms.main(["-l", lst, "--builtin-only", "--no-dns", "--timeout", "1", "-f", "json",
                         "-o", os.path.join(td, "r"), "--burp-import", xml, "--fail-on", "HIGH", "--no-color"])
            self.assertEqual(cm.exception.code, 1)          # temuan HIGH dari impor Burp -> gate gagal
            reports = os.listdir(os.path.join(td, "r"))
            self.assertEqual(len(reports), 3)               # 2 target unik + 1 laporan impor (duplikat dibuang)


if __name__ == "__main__":
    unittest.main()
