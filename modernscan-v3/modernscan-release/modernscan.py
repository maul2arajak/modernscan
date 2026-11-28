#!/usr/bin/env python3
"""
ModernScan v3.0 - Web Security Audit, Burp/ZAP Integration, Code Audit & DevSecOps Runner

Hanya gunakan pada sistem milik sendiri atau yang sudah memberi izin tertulis.
"""

import argparse
import concurrent.futures
import datetime
import html
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import warnings
import xml.etree.ElementTree as ET

VERSION = "3.0.0"
CONFIG = {"proxy": None}  # diisi dari --proxy (mis. Burp Suite)
USER_AGENT = f"Mozilla/5.0 (X11; Linux x86_64) ModernScan/{VERSION}"
MAX_BODY = 1_000_000

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

M_HTTP = "HTTP Headers, Cookies & Tech Audit (Built-in)"
M_TLS = "SSL/TLS, Certificate & HTTPS Redirect Audit (Built-in)"
M_CORS = "CORS & HTTP Methods Audit (Built-in)"
M_PATHS = "Sensitive Files & Endpoint Probe (Built-in)"
M_DNS = "Email Spoofing Protection - SPF/DMARC (Built-in)"

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

WORDLIST_CANDIDATES = [
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
]

RISKY_PORTS = {
    21: ("FTP", "MEDIUM"),
    23: ("Telnet", "HIGH"),
    445: ("SMB", "HIGH"),
    3306: ("MySQL", "HIGH"),
    3389: ("RDP", "HIGH"),
    5432: ("PostgreSQL", "HIGH"),
    6379: ("Redis", "HIGH"),
    9200: ("Elasticsearch", "HIGH"),
    11211: ("Memcached", "HIGH"),
    27017: ("MongoDB", "HIGH"),
}

SECOND_LEVEL_SUFFIXES = {
    "co.id", "go.id", "ac.id", "or.id", "web.id", "sch.id", "my.id", "net.id",
    "co.uk", "org.uk", "com.au", "co.jp", "com.br", "co.in", "com.sg", "com.my",
}


# --------------------------------------------------------------------------
# Helper dasar
# --------------------------------------------------------------------------

def mk(severity, module, detail, fix=None):
    item = {"severity": severity, "module": module, "detail": detail}
    if fix:
        item["fix"] = fix
    return item


def result(name, status, t0, output, findings=None):
    return {
        "name": name,
        "status": status,
        "duration": round(time.time() - t0, 2),
        "output": output,
        "findings": findings or [],
    }


def skipped(name, reason):
    return {"name": name, "status": "SKIPPED", "duration": 0.0, "output": reason, "findings": []}


def normalize_target(raw_target: str):
    raw = raw_target.strip()
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    parsed = urllib.parse.urlparse(raw)
    host = parsed.hostname
    if not host:
        raise ValueError(f"Target tidak valid: {raw_target!r}")
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    netloc = parsed.netloc.rsplit("@", 1)[-1]  # buang user:pass@ bila ada
    return host, f"{scheme}://{netloc}", scheme, port


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class Resp:
    def __init__(self, status, headers, body, url):
        self.status = status
        self.headers = headers  # http.client.HTTPMessage (case-insensitive, multi-value)
        self.body = body
        self.url = url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _insecure_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _read_body(resp):
    return resp.read(MAX_BODY).decode("utf-8", errors="replace")


def fetch_url(url, timeout=10, headers=None, method="GET", follow_redirects=True):
    """Selalu mengembalikan Resp, termasuk untuk status 4xx/5xx (bukan exception)."""
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    handlers = [urllib.request.HTTPSHandler(context=_insecure_ctx())]
    if CONFIG.get("proxy"):
        handlers.append(urllib.request.ProxyHandler({"http": CONFIG["proxy"], "https": CONFIG["proxy"]}))
    if not follow_redirects:
        handlers.append(_NoRedirect())
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return Resp(resp.getcode(), resp.headers, _read_body(resp), resp.geturl())
    except urllib.error.HTTPError as he:
        try:
            body = _read_body(he)
        except Exception:
            body = ""
        finally:
            he.close()
        return Resp(he.code, he.headers, body, he.geturl() or url)


# --------------------------------------------------------------------------
# Modul bawaan
# --------------------------------------------------------------------------

def check_http_basics(host, base_url, timeout=10, custom_headers=None):
    t0 = time.time()
    findings, lines = [], []
    try:
        r = fetch_url(base_url, timeout=timeout, headers=custom_headers)
        h = r.headers
        is_https = urllib.parse.urlparse(r.url).scheme == "https"
        server = h.get("Server") or "Tidak terdeteksi"
        powered = h.get("X-Powered-By") or "Tidak terdeteksi"

        lines += [
            f"Final URL      : {r.url}",
            f"Status Code    : {r.status}",
            f"Server         : {server}",
            f"X-Powered-By   : {powered}",
            "",
            "[Security Headers]",
        ]
        for name in SECURITY_HEADERS:
            val = h.get(name)
            lines.append(f"  [OK]      {name}: {val}" if val else f"  [MISSING] {name}")

        if is_https:
            hsts = h.get("Strict-Transport-Security")
            if not hsts:
                findings.append(mk("MEDIUM", M_HTTP, "Header keamanan hilang: Strict-Transport-Security",
                                   "Tambahkan: Strict-Transport-Security: max-age=31536000; includeSubDomains"))
            else:
                m = re.search(r"max-age=(\d+)", hsts, re.I)
                if not m or int(m.group(1)) < 15552000:
                    findings.append(mk("LOW", M_HTTP, f"HSTS max-age terlalu pendek: {hsts}",
                                       "Gunakan max-age minimal 15552000 (180 hari), idealnya 31536000."))
        csp = h.get("Content-Security-Policy")
        if not csp:
            findings.append(mk("MEDIUM", M_HTTP, "Header keamanan hilang: Content-Security-Policy",
                               "Mulai dengan CSP ketat (default-src 'self') dan longgarkan seperlunya; mitigasi XSS."))
        elif re.search(r"(script-src|default-src)[^;]*'unsafe-(inline|eval)'", csp, re.I):
            findings.append(mk("LOW", M_HTTP, "CSP mengizinkan 'unsafe-inline'/'unsafe-eval' pada script",
                               "Gunakan nonce atau hash untuk script inline."))
        if not h.get("X-Frame-Options") and not (csp and "frame-ancestors" in csp.lower()):
            findings.append(mk("LOW", M_HTTP, "Tidak ada perlindungan clickjacking (X-Frame-Options / frame-ancestors)",
                               "Tambahkan X-Frame-Options: DENY atau CSP frame-ancestors 'none'."))
        if (h.get("X-Content-Type-Options") or "").lower() != "nosniff":
            findings.append(mk("LOW", M_HTTP, "X-Content-Type-Options: nosniff tidak diset",
                               "Tambahkan header X-Content-Type-Options: nosniff."))

        if server != "Tidak terdeteksi" and re.search(r"\d", server):
            findings.append(mk("LOW", M_HTTP, f"Versi server terungkap di header: {server}",
                               "Sembunyikan versi (nginx: server_tokens off; Apache: ServerTokens Prod)."))
        if powered != "Tidak terdeteksi":
            findings.append(mk("LOW", M_HTTP, f"X-Powered-By terungkap: {powered}",
                               "Hapus header X-Powered-By dari konfigurasi framework/server."))

        # Cookie: get_all agar beberapa Set-Cookie tidak saling menimpa
        cookies = h.get_all("Set-Cookie") or []
        if cookies:
            lines += ["", "[Cookies]"]
        for raw in cookies:
            parts = [p.strip() for p in raw.split(";")]
            cname = parts[0].split("=", 1)[0].strip()
            attrs = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
            missing = []
            if "httponly" not in attrs:
                missing.append("No HttpOnly")
            if is_https and "secure" not in attrs:
                missing.append("No Secure")
            if "samesite" not in attrs:
                missing.append("No SameSite")
            if missing:
                summary = ", ".join(missing)
                lines.append(f"  [WEAK] {cname} ({summary})")
                sessionish = re.search(r"sess|auth|token|sid|jwt|login", cname, re.I)
                findings.append(mk("MEDIUM" if sessionish else "LOW", M_HTTP,
                                   f"Cookie '{cname}' lemah: {summary}",
                                   "Set atribut HttpOnly; Secure; SameSite=Lax (atau Strict) pada cookie."))
            else:
                lines.append(f"  [OK]   {cname}")

        # Deteksi teknologi dari header & penanda khas (bukan sekadar kata umum)
        sig = f"{server} {powered}".lower()
        body_l = r.body[:200000].lower()
        techs = set()
        if "cloudflare" in sig or h.get("CF-Ray"):
            techs.add("Cloudflare")
        if "wp-content" in body_l or "wp-includes" in body_l or 'content="wordpress' in body_l:
            techs.add("WordPress")
        if "/media/jui/" in body_l or 'content="joomla' in body_l:
            techs.add("Joomla")
        if "sites/default/files" in body_l or "drupal-settings-json" in body_l:
            techs.add("Drupal")
        if "laravel_session" in " ".join(cookies).lower():
            techs.add("Laravel")
        if "/_next/" in body_l or "__next_data__" in body_l:
            techs.add("Next.js")
        if "data-reactroot" in body_l or "react-dom" in body_l:
            techs.add("React")
        if "nginx" in sig:
            techs.add("Nginx")
        if "apache" in sig:
            techs.add("Apache")
        if "microsoft-iis" in sig:
            techs.add("Microsoft-IIS")
        if "asp.net" in sig or h.get("X-AspNet-Version"):
            techs.add("ASP.NET")
        if "php" in sig:
            techs.add("PHP")
        if techs:
            lines += ["", f"[Detected Tech]: {', '.join(sorted(techs))}"]

        # Mixed content & Subresource Integrity
        if is_https:
            mixed = re.findall(r"<(?:script|iframe)\b[^>]*\bsrc=[\"']http://[^\"']+", r.body, re.I)
            if mixed:
                findings.append(mk("MEDIUM", M_HTTP, f"Mixed content: {len(mixed)} script/iframe dimuat lewat HTTP",
                                   "Muat semua resource lewat HTTPS."))
        ext_hosts = set()
        for tag in re.findall(r"<script\b[^>]*>", r.body, re.I):
            m = re.search(r"\bsrc=[\"']((?:https?:)?//[^\"']+)", tag, re.I)
            if m and "integrity=" not in tag.lower():
                h2 = urllib.parse.urlparse(urllib.parse.urljoin(r.url, m.group(1))).hostname
                if h2 and h2 != host:
                    ext_hosts.add(h2)
        if ext_hosts:
            shown = ", ".join(sorted(ext_hosts)[:5])
            findings.append(mk("LOW", M_HTTP, f"Script eksternal tanpa Subresource Integrity (SRI): {shown}",
                               "Tambahkan atribut integrity + crossorigin pada <script> pihak ketiga, atau host sendiri."))

        res = result(M_HTTP, "OK", t0, "\n".join(lines), findings)
        res["techs"] = sorted(techs)
        return res
    except Exception as exc:
        return result(M_HTTP, "ERROR", t0, f"<{type(exc).__name__} {exc}>")


def _try_legacy_tls(host, port, timeout, version):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ctx = _insecure_ctx()
            ctx.minimum_version = version
            ctx.maximum_version = version
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (ssl.SSLError, OSError, ValueError):
        return False


def check_ssl_tls(host, port, scheme, timeout=10):
    t0 = time.time()
    if scheme != "https":
        return result(
            M_TLS, "SKIPPED", t0,
            "Target menggunakan HTTP (bukan HTTPS); pemeriksaan TLS dilewati.",
            [mk("MEDIUM", M_TLS, "Situs diakses lewat HTTP tanpa enkripsi",
                "Aktifkan HTTPS (mis. Let's Encrypt) dan redirect semua trafik HTTP ke HTTPS.")],
        )
    findings, lines = [], []
    try:
        cert, proto, cipher, verified = {}, None, None, True
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert, proto, cipher = ssock.getpeercert(), ssock.version(), ssock.cipher()
        except ssl.SSLCertVerificationError as exc:
            verified = False
            reason = getattr(exc, "verify_message", str(exc))
            lines.append(f"[!] Sertifikat TIDAK VALID: {reason}")
            findings.append(mk("HIGH", M_TLS, f"Sertifikat TLS tidak valid: {reason}",
                               "Pasang sertifikat dari CA tepercaya yang cocok dengan domain dan belum kedaluwarsa."))
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with _insecure_ctx().wrap_socket(sock, server_hostname=host) as ssock:
                    proto, cipher = ssock.version(), ssock.cipher()

        lines.append(f"TLS Version : {proto}")
        if cipher:
            lines.append(f"Cipher Suite: {cipher[0]}")
        if verified and cert:
            subj = dict(x[0] for x in cert.get("subject", ()))
            issuer = dict(x[0] for x in cert.get("issuer", ()))
            lines.append(f"Common Name : {subj.get('commonName', 'N/A')}")
            lines.append(f"Issuer      : {issuer.get('organizationName') or issuer.get('commonName', 'N/A')}")
            lines.append(f"Valid From  : {cert.get('notBefore', 'N/A')}")
            lines.append(f"Valid Until : {cert.get('notAfter', 'N/A')}")
            if cert.get("notAfter"):
                days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
                lines.append(f"Sisa masa   : {days} hari")
                if days <= 7:
                    findings.append(mk("HIGH", M_TLS, f"Sertifikat hampir kedaluwarsa ({days} hari)",
                                       "Perpanjang sertifikat dan aktifkan pembaruan otomatis (certbot/ACME)."))
                elif days <= 30:
                    findings.append(mk("MEDIUM", M_TLS, f"Sertifikat kedaluwarsa dalam {days} hari",
                                       "Perpanjang sertifikat dan aktifkan pembaruan otomatis (certbot/ACME)."))

        lines.append("")
        lines.append("[Protokol lama]")
        for ver, label in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
            if _try_legacy_tls(host, port, timeout, ver):
                lines.append(f"  [WEAK] Server masih menerima {label}")
                findings.append(mk("MEDIUM", M_TLS, f"Server menerima protokol usang {label}",
                                   "Nonaktifkan TLS 1.0/1.1; izinkan hanya TLS 1.2 dan 1.3."))
            else:
                lines.append(f"  [OK]   {label} ditolak (atau tidak bisa diuji dari klien ini)")

        if port == 443:
            lines += ["", "[Redirect HTTP -> HTTPS]"]
            try:
                r = fetch_url(f"http://{host}/", timeout=timeout, follow_redirects=False)
                loc = r.headers.get("Location", "")
                if r.status in (301, 302, 307, 308) and loc.lower().startswith("https://"):
                    lines.append(f"  [OK]   {r.status} -> {loc}")
                else:
                    lines.append(f"  [WEAK] Port 80 merespons {r.status} tanpa redirect ke HTTPS")
                    findings.append(mk("MEDIUM", M_TLS, "HTTP tidak diarahkan ke HTTPS",
                                       "Tambahkan redirect 301 dari HTTP ke HTTPS di web server/CDN."))
            except Exception:
                lines.append("  [OK]   Port 80 tidak merespons")
        return result(M_TLS, "OK", t0, "\n".join(lines), findings)
    except Exception as exc:
        return result(M_TLS, "ERROR", t0, f"{type(exc).__name__}: {exc}", findings)


def check_cors_methods(base_url, timeout=10, custom_headers=None):
    t0 = time.time()
    findings, lines = [], ["[CORS Check]"]
    evil = "https://evil-check.example"
    try:
        r = fetch_url(base_url, timeout=timeout, headers={**(custom_headers or {}), "Origin": evil})
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        creds = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
        if acao == evil:
            if creds:
                lines.append(f"  [ALERT] Origin sembarang direfleksi DENGAN credentials: {acao}")
                findings.append(mk("HIGH", M_CORS, "CORS merefleksi Origin sembarang dengan Allow-Credentials: true",
                                   "Gunakan allowlist origin yang eksplisit; jangan refleksikan header Origin."))
            else:
                lines.append(f"  [WARN] Origin sembarang direfleksi: {acao}")
                findings.append(mk("LOW", M_CORS, f"CORS merefleksi Origin sembarang: {acao}",
                                   "Gunakan allowlist origin yang eksplisit."))
        elif acao == "*":
            if creds:
                lines.append("  [WARN] Wildcard (*) dengan Allow-Credentials: true (konfigurasi tidak valid)")
                findings.append(mk("MEDIUM", M_CORS, "CORS wildcard (*) bersama Access-Control-Allow-Credentials: true",
                                   "Hapus wildcard bila credentials dipakai; gunakan origin spesifik."))
            else:
                lines.append("  [INFO] Wildcard (*) tanpa credentials (wajar untuk konten publik)")
        else:
            lines.append("  [OK]   Tidak ada refleksi origin sembarangan.")

        lines += ["", "[HTTP Methods (OPTIONS)]"]
        try:
            o = fetch_url(base_url, timeout=timeout, headers=custom_headers, method="OPTIONS")
            allow = o.headers.get("Allow", "")
            if allow:
                lines.append(f"  Allow: {allow}")
                up = allow.upper()
                if "TRACE" in up:
                    findings.append(mk("MEDIUM", M_CORS, "Metode HTTP berisiko diizinkan: TRACE",
                                       "Nonaktifkan TRACE di web server."))
                for risky in ("PUT", "DELETE"):
                    if risky in up:
                        findings.append(mk("LOW", M_CORS, f"Metode HTTP berisiko diizinkan di root: {risky}",
                                           "Batasi metode tulis hanya pada endpoint yang memerlukan dan terautentikasi."))
            else:
                lines.append("  Header Allow tidak dikembalikan oleh server.")
        except Exception:
            lines.append("  Header Allow tidak dikembalikan oleh server.")
        return result(M_CORS, "OK", t0, "\n".join(lines), findings)
    except Exception as exc:
        return result(M_CORS, "ERROR", t0, f"[CORS Check] Error: {exc}")


def _json_list_has(body, key):
    try:
        data = json.loads(body)
    except ValueError:
        return False
    return isinstance(data, list) and any(isinstance(x, dict) and key in x for x in data)


def _env_like(r):
    return bool(re.search(r"^[A-Za-z_][A-Za-z0-9_]*=.+$", r.body, re.M)) and "<html" not in r.body[:500].lower()


# (path, deskripsi, severity bila valid, validator, saran)
# validator=None -> hanya informasional. Validator mencegah false positive pada SPA / soft-404.
SENSITIVE_PATHS = [
    ("/robots.txt", "Robots exclusion file", None, None, None),
    ("/sitemap.xml", "XML Sitemap", None, None, None),
    ("/.env", "File environment (kebocoran secret)", "CRITICAL", _env_like,
     "Blokir akses ke dotfile di web server dan ROTASI semua secret yang ada di file ini."),
    ("/.git/HEAD", "Metadata repository Git terbuka", "HIGH", lambda r: r.body.startswith("ref:"),
     "Blokir /.git di web server; jangan deploy folder .git ke production."),
    ("/.git/config", "Konfigurasi Git terbuka", "HIGH", lambda r: "[core]" in r.body,
     "Blokir /.git di web server; jangan deploy folder .git ke production."),
    ("/.DS_Store", "File .DS_Store terbuka", "LOW", lambda r: "Bud1" in r.body[:64],
     "Hapus .DS_Store dari server dan tambahkan ke .gitignore."),
    ("/phpinfo.php", "Halaman PHPInfo", "HIGH", lambda r: "phpinfo()" in r.body or "PHP Version" in r.body,
     "Hapus phpinfo.php dari production."),
    ("/server-status", "Apache server-status terbuka", "MEDIUM", lambda r: "Apache Server Status" in r.body,
     "Batasi /server-status hanya untuk localhost."),
    ("/actuator/env", "Spring Boot Actuator /env terbuka", "HIGH", lambda r: "propertySources" in r.body,
     "Batasi endpoint actuator (management.endpoints.web.exposure) dan wajibkan autentikasi."),
    ("/backup.sql", "Dump database terbuka", "CRITICAL",
     lambda r: "CREATE TABLE" in r.body or "INSERT INTO" in r.body,
     "Hapus backup dari webroot, simpan di lokasi privat, dan rotasi kredensial."),
    ("/database.sql", "Dump database terbuka", "CRITICAL",
     lambda r: "CREATE TABLE" in r.body or "INSERT INTO" in r.body,
     "Hapus backup dari webroot, simpan di lokasi privat, dan rotasi kredensial."),
    ("/wp-json/wp/v2/users", "WordPress REST API: enumerasi user", "MEDIUM", lambda r: _json_list_has(r.body, "slug"),
     "Batasi endpoint users REST API untuk pengguna yang belum login."),
    ("/swagger.json", "Dokumentasi API (Swagger) terbuka", "LOW", lambda r: '"swagger"' in r.body or '"openapi"' in r.body,
     "Batasi dokumentasi API internal di production atau lindungi dengan autentikasi."),
    ("/openapi.json", "Dokumentasi API (OpenAPI) terbuka", "LOW", lambda r: '"openapi"' in r.body,
     "Batasi dokumentasi API internal di production atau lindungi dengan autentikasi."),
    ("/wp-login.php", "WordPress login endpoint", None, None, None),
    ("/xmlrpc.php", "WordPress XML-RPC endpoint", None, None, None),
    ("/readme.html", "WordPress version disclosure file", None, None, None),
    ("/login/", "Login page endpoint", None, None, None),
    ("/admin/", "Admin panel endpoint", None, None, None),
    ("/api/", "API endpoint", None, None, None),
]


def check_sensitive_paths(base_url, timeout=8, custom_headers=None):
    t0 = time.time()
    root = base_url.rstrip("/") + "/"

    # Baseline soft-404: banyak SPA mengembalikan 200 untuk path apa pun
    baseline = None
    try:
        rnd = fetch_url(urllib.parse.urljoin(root, f"modernscan-{uuid.uuid4().hex[:10]}"),
                        timeout=timeout, headers=custom_headers)
        if rnd.status == 200:
            baseline = len(rnd.body)
    except Exception:
        pass

    def probe(item):
        path, desc, sev, validator, fix = item
        try:
            r = fetch_url(urllib.parse.urljoin(root, path.lstrip("/")), timeout=timeout, headers=custom_headers)
        except Exception:
            return None, None
        if r.status == 200:
            if validator:
                if validator(r):
                    return (f"[200] {path:<26} | {sev} | {desc}",
                            mk(sev, M_PATHS, f"File/endpoint sensitif terbuka (HTTP 200): {path} - {desc}", fix))
                return None, None
            if baseline is not None and abs(len(r.body) - baseline) <= max(50, 0.05 * baseline):
                return None, None  # kemungkinan soft-404
            return f"[200] {path:<26} | INFO | {desc}", None
        if r.status in (401, 403, 405):
            return f"[{r.status}] {path:<26} | INFO | Restricted/Forbidden ({desc})", None
        return None, None

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        probed = list(pool.map(probe, SENSITIVE_PATHS))
    lines = [ln for ln, _ in probed if ln]
    findings = [f for _, f in probed if f]

    try:
        st = fetch_url(urllib.parse.urljoin(root, ".well-known/security.txt"), timeout=timeout, headers=custom_headers)
        if st.status == 200 and "contact:" in st.body.lower():
            lines.append("[200] /.well-known/security.txt  | INFO | security.txt tersedia")
        else:
            findings.append(mk("INFO", M_PATHS, "security.txt tidak ditemukan",
                               "Tambahkan /.well-known/security.txt agar peneliti keamanan tahu cara melapor (securitytxt.org)."))
    except Exception:
        pass

    if not lines:
        lines.append("Tidak ada path sensitif yang merespons.")
    return result(M_PATHS, "OK", t0, "\n".join(lines), findings)


def registrable_domain(host):
    if is_ip(host) or "." not in host:
        return None
    labels = host.lower().split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in SECOND_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def doh_txt(name, timeout=8):
    """Query TXT lewat DNS-over-HTTPS Cloudflare (hanya stdlib, tanpa dnspython)."""
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode({"name": name, "type": "TXT"})
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    out = []
    for ans in data.get("Answer", []) or []:
        if ans.get("type") == 16:
            raw = ans.get("data", "")
            chunks = re.findall(r'"([^"]*)"', raw)
            out.append("".join(chunks) if chunks else raw)
    return out


def check_email_dns(host, timeout=8):
    t0 = time.time()
    domain = registrable_domain(host)
    if not domain:
        return skipped(M_DNS, "Target berupa IP/hostname lokal; pemeriksaan SPF/DMARC dilewati.")
    findings, lines = [], [f"Domain: {domain}"]
    try:
        spf = [t for t in doh_txt(domain, timeout) if t.lower().startswith("v=spf1")]
        dmarc = [t for t in doh_txt(f"_dmarc.{domain}", timeout) if t.lower().startswith("v=dmarc1")]
    except Exception as exc:
        return skipped(M_DNS, f"Query DNS-over-HTTPS gagal ({type(exc).__name__}: {exc}); dilewati.")
    if spf:
        lines.append(f"  [OK]      SPF  : {spf[0]}")
        if re.search(r"[+?]all\b", spf[0]):
            findings.append(mk("MEDIUM", M_DNS, f"SPF terlalu longgar ({domain})",
                               "Akhiri SPF dengan '-all' atau '~all' agar email palsu ditolak."))
    else:
        lines.append("  [MISSING] SPF")
        findings.append(mk("LOW", M_DNS, f"Record SPF tidak ditemukan untuk {domain}",
                           "Tambahkan TXT 'v=spf1 include:<penyedia-email> -all' (atau 'v=spf1 -all' bila domain tidak kirim email)."))
    if dmarc:
        lines.append(f"  [OK]      DMARC: {dmarc[0]}")
        if re.search(r"\bp=none\b", dmarc[0], re.I):
            findings.append(mk("INFO", M_DNS, f"DMARC hanya memantau (p=none) untuk {domain}",
                               "Naikkan bertahap ke p=quarantine lalu p=reject."))
    else:
        lines.append("  [MISSING] DMARC")
        findings.append(mk("LOW", M_DNS, f"Record DMARC tidak ditemukan untuk {domain}",
                           "Tambahkan TXT _dmarc: 'v=DMARC1; p=quarantine; rua=mailto:dmarc@domain-anda'."))
    return result(M_DNS, "OK", t0, "\n".join(lines), findings)


# --------------------------------------------------------------------------
# Tool eksternal + parser output
# --------------------------------------------------------------------------

def parse_sqlmap(out):
    lower = out.lower()
    hit = ("sqlmap identified the following injection point" in lower
           or re.search(r"parameter '[^']+' is vulnerable", out, re.I)
           or re.search(r"parameter '[^']+' appears to be '.+' injectable", out, re.I))
    if not hit:
        return []
    params = sorted(set(p.strip() for p in re.findall(r"^Parameter: (.+)$", out, re.M)))
    detail = "SQL Injection terkonfirmasi oleh sqlmap"
    if params:
        detail += f" ({'; '.join(params[:5])})"
    return [mk("CRITICAL", "", detail,
               "Gunakan prepared statement/parameterized query dan validasi input; jangan menyusun SQL dari string.")]


def parse_nmap(out):
    findings = []
    for m in re.finditer(r"^(\d+)/tcp\s+open\s+(\S+)", out, re.M):
        port = int(m.group(1))
        if port in RISKY_PORTS:
            label, sev = RISKY_PORTS[port]
            findings.append(mk(sev, "", f"Port {port}/{label} terbuka ke internet",
                               "Tutup port di firewall/security group atau batasi ke IP tepercaya/VPN."))
    return findings


def parse_nuclei(out):
    findings = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        info = d.get("info", {})
        sev = str(info.get("severity", "info")).upper()
        sev = sev if sev in SEVERITY_RANK else "LOW"
        findings.append(mk(sev, "", f"[{d.get('template-id', '?')}] {info.get('name', '')} @ {d.get('matched-at', '')}",
                           (info.get("remediation") or "Lihat referensi template nuclei terkait.").strip()))
    return findings


def _map_sev(value, mapping, default="LOW"):
    return mapping.get(str(value).upper(), default)


def parse_trivy(out):
    data = json.loads(out)
    findings = []
    for res in data.get("Results", []) or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities", []) or []:
            fixed = v.get("FixedVersion")
            findings.append(mk(_map_sev(v.get("Severity"), {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}),
                               "", f"{v.get('VulnerabilityID')} di {v.get('PkgName')} {v.get('InstalledVersion')} ({target})",
                               f"Upgrade ke {fixed}" if fixed else "Belum ada versi perbaikan; pantau advisory/ganti paket."))
        for s in res.get("Secrets", []) or []:
            findings.append(mk(_map_sev(s.get("Severity"), {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM"}, "HIGH"),
                               "", f"Secret terdeteksi: {s.get('Title') or s.get('RuleID')} di {target}:{s.get('StartLine', '?')}",
                               "Hapus dari kode, rotasi secret, dan simpan di secret manager."))
        for m in res.get("Misconfigurations", []) or []:
            findings.append(mk(_map_sev(m.get("Severity"), {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}),
                               "", f"Misconfig {m.get('ID')}: {m.get('Title')} ({target})",
                               m.get("Resolution") or "Lihat dokumentasi Trivy untuk ID terkait."))
    return findings


def parse_semgrep(out):
    data = json.loads(out)
    findings = []
    for r in data.get("results", []) or []:
        extra = r.get("extra", {})
        sev = _map_sev(extra.get("severity"), {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"})
        findings.append(mk(sev, "", f"{r.get('check_id', '?').split('.')[-1]} di {r.get('path')}:{r.get('start', {}).get('line', '?')}"
                                    f" - {(extra.get('message') or '').strip()[:160]}",
                           "Perbaiki sesuai penjelasan aturan Semgrep terkait."))
    return findings


def parse_gitleaks_file(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path, encoding="utf-8") as f:
        data = json.load(f) or []
    # Nilai secret SENGAJA tidak ikut dilaporkan agar laporan tidak membocorkannya lagi.
    return [mk("HIGH", "", f"Potensi secret ({d.get('RuleID')}) di {d.get('File')}:{d.get('StartLine')}",
               "Hapus dari kode DAN riwayat git, rotasi secret, simpan di secret manager/CI secrets.") for d in data]


def run_external_tool(name, cmd, timeout=180, parser=None, raw=True, hint=None):
    t0 = time.time()
    if shutil.which(cmd[0]) is None:
        hint = hint or "Jalankan ./install_tools.sh untuk memasang."
        return skipped(name, f"Tool '{cmd[0]}' belum terinstal di sistem. {hint}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        stdout, stderr = proc.stdout or "", proc.stderr or ""
        combined = (stdout + (("\n" + stderr) if stderr else "")).strip()
        findings = []
        if parser:
            try:
                findings = parser(combined if raw else stdout)
            except (ValueError, KeyError, TypeError) as exc:
                return result(name, "ERROR", t0, f"Gagal membaca output {cmd[0]}: {exc}\n{combined[:2000]}")
            for f in findings:
                f["module"] = name
        if raw:
            output = (combined or "(Tidak ada output)")[:12000]
        else:
            top = sorted(findings, key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))[:100]
            output = f"{len(findings)} temuan\n" + "\n".join(f"[{f['severity']}] {f['detail']}" for f in top)
        return result(name, "OK", t0, output, findings)
    except subprocess.TimeoutExpired:
        return result(name, "ERROR", t0, f"Eksekusi {cmd[0]} melewati batas waktu ({timeout}s).")
    except Exception as exc:
        return result(name, "ERROR", t0, str(exc))


def run_sqlmap_module(target_url, cookie=None, extra_headers=None, level=1, risk=1, timeout=180):
    cmd = ["sqlmap", "-u", target_url, "--batch", "--crawl=1", "--forms",
           f"--level={level}", f"--risk={risk}", "--smart"]
    if cookie:
        cmd.extend(["--cookie", cookie])
    if CONFIG.get("proxy"):
        cmd.extend(["--proxy", CONFIG["proxy"]])
    other = {k: v for k, v in (extra_headers or {}).items() if k.lower() != "cookie"}
    if other:
        cmd.extend(["--headers", "\n".join(f"{k}: {v}" for k, v in other.items())])
    return run_external_tool("SQL Injection Audit (sqlmap)", cmd, timeout=timeout, parser=parse_sqlmap)


def run_gitleaks(path, timeout=180):
    tmp = tempfile.NamedTemporaryFile(prefix="gitleaks_", suffix=".json", delete=False)
    tmp.close()
    cmd = ["gitleaks", "detect", "--source", path, "--no-banner", "--exit-code", "0",
           "--report-format", "json", "--report-path", tmp.name]
    if not os.path.isdir(os.path.join(path, ".git")):
        cmd.append("--no-git")
    try:
        return run_external_tool("Secret Scan (gitleaks)", cmd, timeout=timeout,
                                 parser=lambda _out: parse_gitleaks_file(tmp.name), raw=False,
                                 hint="Pasang gitleaks: https://github.com/gitleaks/gitleaks")
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


def pick_wordlist(custom=None):
    for p in ([custom] if custom else []) + WORDLIST_CANDIDATES:
        if p and os.path.isfile(p):
            return p
    return None


# --------------------------------------------------------------------------
# Notifikasi, CI gate, laporan
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# v3.0: parser tambahan (sslscan, subfinder, wpscan, nmap-vuln, dnsrecon, ZAP)
#       + integrasi Burp Suite + panduan perbaikan untuk developer
# --------------------------------------------------------------------------

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _strip_html(text, limit=600):
    text = re.sub(r"<[^>]+>", " ", text or "")
    text = re.sub(r"\s+", " ", html.unescape(text)).strip()
    return text[:limit]


def parse_sslscan(out):
    out = ANSI_RE.sub("", out)
    findings = []
    for m in re.finditer(r"^\s*(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1)\s+enabled\b", out, re.M):
        proto = m.group(1)
        findings.append(mk("HIGH" if proto.startswith("SSL") else "MEDIUM", "",
                           f"sslscan: protokol usang {proto} aktif",
                           "Nonaktifkan SSLv2/v3 dan TLS 1.0/1.1; izinkan hanya TLS 1.2 dan 1.3."))
    if re.search(r"^\s*\S+\s+vulnerable to heartbleed", out, re.M | re.I):
        findings.append(mk("CRITICAL", "", "sslscan: server rentan Heartbleed",
                           "Segera upgrade OpenSSL, ganti sertifikat dan kunci privat, dan paksa reset password."))
    weak = set()
    for m in re.finditer(r"^\s*(?:Accepted|Preferred)\s+\S+\s+\d+ bits\s+(\S+)", out, re.M):
        if re.search(r"RC4|NULL|EXP|DES-CBC3|3DES|MD5", m.group(1)):
            weak.add(m.group(1))
    if weak:
        findings.append(mk("MEDIUM", "", f"sslscan: cipher lemah diterima: {', '.join(sorted(weak))}",
                           "Hapus cipher RC4/3DES/NULL/EXPORT dari konfigurasi TLS."))
    if re.search(r"Compression enabled", out):
        findings.append(mk("MEDIUM", "", "sslscan: kompresi TLS aktif (risiko CRIME)",
                           "Nonaktifkan kompresi TLS."))
    return findings


def parse_subfinder(out):
    subs = sorted({ln.strip().lower() for ln in out.splitlines()
                   if re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}", ln.strip().lower())})
    if not subs:
        return []
    shown = ", ".join(subs[:15]) + (" ..." if len(subs) > 15 else "")
    return [mk("INFO", "", f"{len(subs)} subdomain ditemukan: {shown}",
               "Tinjau semua subdomain; hapus DNS record layanan yang sudah tidak dipakai (cegah subdomain takeover).")]


def parse_wpscan(out):
    data = json.loads(out)
    findings = []

    def ver(obj):
        return ((obj or {}).get("version") or {}).get("number", "?")

    v = data.get("version") or {}
    for vuln in v.get("vulnerabilities") or []:
        findings.append(mk("HIGH", "", f"WordPress {v.get('number', '?')}: {vuln.get('title')}",
                           "Update WordPress ke versi terbaru."))
    if v.get("status") in ("insecure", "outdated"):
        findings.append(mk("HIGH" if v.get("status") == "insecure" else "MEDIUM", "",
                           f"Versi WordPress {v.get('number', '?')} berstatus {v.get('status')}",
                           "Update WordPress ke versi terbaru dan aktifkan auto-update."))
    groups = []
    groups += [("Plugin", s, p) for s, p in (data.get("plugins") or {}).items()]
    groups += [("Tema", s, p) for s, p in (data.get("themes") or {}).items()]
    if data.get("main_theme"):
        groups.append(("Tema", (data["main_theme"] or {}).get("slug", "main"), data["main_theme"]))
    for kind, slug, p in groups:
        for vuln in (p or {}).get("vulnerabilities") or []:
            fixed = vuln.get("fixed_in")
            findings.append(mk("HIGH", "", f"{kind} {slug} {ver(p)}: {vuln.get('title')}",
                               f"Update {kind.lower()} {slug} ke >= {fixed}" if fixed else
                               f"Update/hapus {kind.lower()} {slug}."))
        if (p or {}).get("outdated"):
            findings.append(mk("LOW", "", f"{kind} {slug} {ver(p)} sudah usang",
                               f"Update {kind.lower()} {slug} ke versi terbaru."))
    users = data.get("users") or {}
    if users:
        findings.append(mk("LOW", "", f"{len(users)} username WordPress dapat dienumerasi: {', '.join(list(users)[:5])}",
                           "Batasi REST API users dan author archives; gunakan 2FA dan pembatas login."))
    return findings


def parse_nmap_vuln(out):
    findings = []
    for m in re.finditer(r"\|\s+VULNERABLE:\s*\n\|\s+([^\n]+)", out):
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", out[m.end():m.end() + 600])))
        extra = f" ({', '.join(cves)})" if cves else ""
        findings.append(mk("HIGH", "", f"nmap vuln: {m.group(1).strip()}{extra}",
                           "Update layanan terkait ke versi yang sudah ditambal; lihat CVE untuk detail."))
    return findings


def parse_dnsrecon(out):
    if re.search(r"zone transfer was successful", out, re.I):
        return [mk("HIGH", "", "dnsrecon: zone transfer (AXFR) berhasil",
                   "Batasi AXFR hanya ke secondary nameserver tepercaya (allow-transfer).")]
    return []


def parse_zap_file(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    risk = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
    out = []
    for site in data.get("site") or []:
        for a in site.get("alerts") or []:
            insts = a.get("instances") or []
            uri = insts[0].get("uri", "") if insts else site.get("@name", "")
            more = f" (+{len(insts) - 1} lokasi lain)" if len(insts) > 1 else ""
            out.append(mk(risk.get(str(a.get("riskcode", "1")), "LOW"), "",
                          f"[ZAP] {a.get('name') or a.get('alert')} @ {uri}{more}",
                          _strip_html(a.get("solution")) or "Lihat referensi alert ZAP terkait."))
    return out


def run_zap_baseline(target_url, timeout=600):
    name = "Baseline Scan (OWASP ZAP via Docker)"
    tmpdir = tempfile.mkdtemp(prefix="zap_")
    try:
        os.chmod(tmpdir, 0o777)  # container ZAP berjalan sebagai user non-root
        cmd = ["docker", "run", "--rm", "-v", f"{tmpdir}:/zap/wrk/:rw", "-t",
               "ghcr.io/zaproxy/zaproxy:stable", "zap-baseline.py", "-t", target_url, "-J", "zap.json", "-I"]
        return run_external_tool(name, cmd, timeout=timeout,
                                 parser=lambda _o: parse_zap_file(os.path.join(tmpdir, "zap.json")),
                                 raw=False, hint="Pasang Docker: https://docs.docker.com/engine/install/")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# ---- Burp Suite --------------------------------------------------------

BURP_SEV = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW",
            "information": "INFO", "info": "INFO"}
M_BURP_IMPORT = "Burp Suite (impor laporan XML)"
M_BURP_API = "Burp Suite Scan (REST API)"


def parse_burp_xml(path):
    """Baca ekspor XML Burp ('Report issues' -> XML). Menolak deklarasi ENTITY (XXE / billion laughs)."""
    limit = 100_000_000
    with open(path, "rb") as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("File XML terlalu besar (>100 MB)")
    if re.search(rb"<!ENTITY", raw, re.I):
        raise ValueError("XML ditolak: mengandung deklarasi ENTITY")
    root = ET.fromstring(raw)  # DOCTYPE bawaan Burp hanya berisi ELEMENT, aman
    findings = []
    for issue in root.iter("issue"):
        def t(tag):
            el = issue.find(tag)
            return (el.text or "").strip() if el is not None and el.text else ""
        name = t("name") or "Burp issue"
        where = f"{t('host')}{t('path') or t('location')}"
        sev = BURP_SEV.get(t("severity").lower(), "LOW")
        conf = t("confidence")
        fix = _strip_html(t("remediationDetail") or t("remediationBackground")) or "Lihat latar belakang isu di Burp."
        detail = f"[Burp] {name} @ {where}" + (f" (confidence: {conf})" if conf else "")
        findings.append(mk(sev, M_BURP_IMPORT, detail, fix))
    return findings


def import_burp_report(path):
    t0 = time.time()
    if not os.path.isfile(path):
        return result(M_BURP_IMPORT, "ERROR", t0, f"File tidak ditemukan: {path}")
    try:
        findings = parse_burp_xml(path)
    except (ET.ParseError, ValueError) as exc:
        return result(M_BURP_IMPORT, "ERROR", t0, f"Gagal membaca {path}: {exc}")
    top = sorted(findings, key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))[:100]
    out = f"{len(findings)} isu dari {os.path.basename(path)}\n" + "\n".join(f"[{f['severity']}] {f['detail']}" for f in top)
    return result(M_BURP_IMPORT, "OK", t0, out, findings)


def _local_request(method, url, data=None, timeout=15):
    """Request langsung (tanpa proxy) ke API lokal, mis. Burp REST API."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.getcode(), resp.headers, resp.read(5_000_000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as he:
        try:
            return he.code, he.headers, he.read(100_000).decode("utf-8", errors="replace")
        finally:
            he.close()


def run_burp_scan(api_url, api_key, target_url, timeout=900, poll=5):
    """Jalankan scan Burp Suite Professional lewat REST API (butuh Burp Pro + REST API aktif)."""
    t0 = time.time()
    base = api_url.rstrip("/")
    if api_key:
        base += "/" + urllib.parse.quote(api_key, safe="")
    base += "/v0.1"
    payload = {"urls": [target_url],
               "scope": {"include": [{"rule": target_url}], "type": "SimpleScope"}}
    try:
        status, headers, body = _local_request("POST", base + "/scan", json.dumps(payload).encode())
        if status not in (200, 201):
            return result(M_BURP_API, "ERROR", t0, f"Burp REST API menolak scan (HTTP {status}): {body[:300]}")
        task_id = (headers.get("Location") or "").strip().strip("/").split("/")[-1]
        if not task_id:
            return result(M_BURP_API, "ERROR", t0, "Burp tidak mengembalikan ID scan (header Location kosong).")
        data, finished = {}, False
        deadline = time.time() + timeout
        while time.time() < deadline:
            status, _, body = _local_request("GET", f"{base}/scan/{task_id}")
            if status != 200:
                return result(M_BURP_API, "ERROR", t0, f"Gagal membaca status scan (HTTP {status}): {body[:300]}")
            data = json.loads(body)
            if data.get("scan_status") in ("succeeded", "failed"):
                finished = True
                break
            time.sleep(poll)
        findings = []
        for ev in data.get("issue_events") or []:
            iss = ev.get("issue") or {}
            if not iss:
                continue
            sev = BURP_SEV.get(str(iss.get("severity", "low")).lower(), "LOW")
            fix = _strip_html(iss.get("remediation_detail") or iss.get("remediation_background")
                              or iss.get("remediation")) or "Lihat latar belakang isu di Burp."
            findings.append(mk(sev, M_BURP_API,
                               f"[Burp] {iss.get('name', 'issue')} @ {iss.get('origin', '')}{iss.get('path', '')}", fix))
        if data.get("scan_status") == "failed":
            return result(M_BURP_API, "ERROR", t0, "Scan Burp berakhir dengan status 'failed'.", findings)
        note = "" if finished else f"\n[!] Batas waktu {timeout}s tercapai; hasil di bawah bersifat parsial."
        out = f"Status: {data.get('scan_status', '?')} | {len(findings)} isu{note}\n" + "\n".join(
            f"[{f['severity']}] {f['detail']}" for f in findings[:100])
        return result(M_BURP_API, "OK" if finished else "ERROR", t0, out, findings)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return result(M_BURP_API, "ERROR", t0,
                      f"Tidak bisa menghubungi Burp REST API di {api_url}: {exc}\n"
                      "Aktifkan di Burp Pro: Settings -> Suite -> REST API.")


# ---- Panduan perbaikan untuk developer ---------------------------------

GUIDE_RULES = [
    ("headers", r"Header keamanan hilang|HSTS max-age|CSP mengizinkan|clickjacking|X-Content-Type-Options"),
    ("cookies", r"Cookie '"),
    ("tls", r"protokol usang|TLS 1\.[01]|Sertifikat|sertifikat|cipher lemah"),
    ("redirect", r"tidak diarahkan ke HTTPS|tanpa enkripsi"),
    ("files", r"File/endpoint sensitif terbuka"),
    ("cors", r"CORS"),
    ("tokens", r"Versi server terungkap|X-Powered-By"),
    ("methods", r"TRACE|Metode HTTP berisiko"),
    ("email", r"SPF|DMARC"),
    ("sri", r"SRI|Mixed content"),
    ("sqli", r"SQL Injection|sql-injection|SQL injection"),
    ("secrets", r"[Ss]ecret"),
    ("deps", r"CVE-\d{4}-"),
    ("ports", r"Port \d+/"),
]

GUIDE = {
    "headers": ("Pasang security headers", "Uji dulu dengan Content-Security-Policy-Report-Only di staging agar situs tidak rusak.", [
        ("Nginx", "nginx", r'''add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; base-uri 'self'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;'''),
        ("Apache", "apache", r'''Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; base-uri 'self'"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "DENY"
Header always set Referrer-Policy "strict-origin-when-cross-origin"'''),
        ("Node.js / Express", "javascript", r'''// npm install helmet
const helmet = require('helmet');
app.use(helmet()); // sesuaikan CSP dengan sumber script/style yang Anda pakai'''),
    ]),
    "cookies": ("Amankan cookie", "Terapkan HttpOnly, Secure, dan SameSite pada cookie sesi.", [
        ("Express (express-session)", "javascript", r'''app.use(session({
  cookie: { httpOnly: true, secure: true, sameSite: 'lax' }
}));'''),
        ("Django (settings.py)", "python", r'''SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SECURE = True'''),
        ("Laravel (config/session.php)", "php", r''''secure' => true,
'http_only' => true,
'same_site' => 'lax','''),
        ("PHP (php.ini)", "ini", r'''session.cookie_httponly = 1
session.cookie_secure = 1
session.cookie_samesite = Lax'''),
    ]),
    "tls": ("Perkuat TLS dan sertifikat", "Gunakan sertifikat gratis dari Let's Encrypt dengan pembaruan otomatis.", [
        ("Nginx", "nginx", r'''ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;'''),
        ("Apache", "apache", r'''SSLProtocol -all +TLSv1.2 +TLSv1.3'''),
        ("Sertifikat otomatis (certbot)", "bash", r'''sudo certbot --nginx -d contoh.com -d www.contoh.com
sudo certbot renew --dry-run   # pastikan pembaruan otomatis berjalan'''),
    ]),
    "redirect": ("Paksa HTTPS", "Semua trafik HTTP harus dialihkan ke HTTPS.", [
        ("Nginx", "nginx", r'''server {
    listen 80;
    server_name contoh.com www.contoh.com;
    return 301 https://$host$request_uri;
}'''),
        ("Apache (.htaccess)", "apache", r'''RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]'''),
    ]),
    "files": ("Tutup file sensitif yang terbuka", "PENTING: bila .env/backup pernah terbuka, anggap isinya bocor. Ganti (rotasi) semua password/API key di dalamnya.", [
        ("Nginx", "nginx", r'''location ~ /\.(?!well-known) { deny all; }
location ~* \.(sql|bak|zip|tar|gz|env|log)$ { deny all; }'''),
        ("Apache", "apache", r'''<FilesMatch "^\.">
    Require all denied
</FilesMatch>
RedirectMatch 404 /\.git'''),
        ("Praktik terbaik", "text", r'''- Simpan .env di luar webroot; jangan deploy folder .git.
- Hapus phpinfo.php, dump database, dan backup dari server.
- Tambahkan file tersebut ke .gitignore.'''),
    ]),
    "cors": ("Batasi CORS dengan allowlist", "Jangan merefleksikan header Origin begitu saja, terutama bila memakai credentials.", [
        ("Express (cors)", "javascript", r'''const cors = require('cors');
const allowed = ['https://app.contoh.com'];
app.use(cors({ origin: (o, cb) => cb(null, !o || allowed.includes(o)), credentials: true }));'''),
    ]),
    "tokens": ("Sembunyikan versi server", "Mengurangi informasi yang membantu penyerang memilih eksploit.", [
        ("Nginx", "nginx", "server_tokens off;"),
        ("Apache", "apache", "ServerTokens Prod\nServerSignature Off"),
        ("PHP (php.ini)", "ini", "expose_php = Off"),
        ("Express", "javascript", "app.disable('x-powered-by');"),
    ]),
    "methods": ("Nonaktifkan metode HTTP berisiko", "TRACE tidak diperlukan; batasi PUT/DELETE hanya pada endpoint yang butuh.", [
        ("Apache", "apache", "TraceEnable Off"),
        ("Nginx", "nginx", r'''if ($request_method !~ ^(GET|HEAD|POST|OPTIONS)$) { return 405; }'''),
    ]),
    "email": ("Cegah pemalsuan email domain (SPF/DMARC)", "Ganti nilai sesuai penyedia email Anda. Naikkan DMARC bertahap dari p=none ke quarantine lalu reject.", [
        ("Record DNS (TXT)", "text", r'''contoh.com.         TXT  "v=spf1 include:_spf.penyedia-email.com -all"
_dmarc.contoh.com.  TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc@contoh.com"'''),
    ]),
    "sri": ("Pakai SRI dan hindari mixed content", "Pastikan semua resource dimuat lewat HTTPS dan script pihak ketiga diberi hash.", [
        ("Buat hash SRI", "bash", r'''curl -s https://cdn.contoh.net/lib.js | openssl dgst -sha384 -binary | openssl base64 -A'''),
        ("HTML", "html", r'''<script src="https://cdn.contoh.net/lib.js"
        integrity="sha384-HASH_DARI_PERINTAH_DI_ATAS"
        crossorigin="anonymous"></script>'''),
    ]),
    "sqli": ("Perbaiki SQL Injection", "Jangan pernah menyusun query dari string input. Gunakan parameterized query/ORM, dan beri user database hak akses minimal.", [
        ("Python", "python", r'''cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))'''),
        ("Node.js (pg)", "javascript", r'''await client.query('SELECT * FROM users WHERE id = $1', [id]);'''),
        ("PHP (PDO)", "php", r'''$st = $pdo->prepare('SELECT * FROM users WHERE id = :id');
$st->execute(['id' => $id]);'''),
    ]),
    "secrets": ("Tangani secret yang bocor", "Menghapus file saja tidak cukup: secret tetap ada di riwayat git dan harus dianggap bocor.", [
        ("Langkah", "text", r'''1. ROTASI secret (buat yang baru, cabut yang lama) - lakukan ini lebih dulu.
2. Hapus dari kode; pindahkan ke environment variable / secret manager / CI secrets.
3. Bersihkan riwayat git (git filter-repo) bila repo pernah publik.
4. Cegah terulang: pasang pre-commit hook gitleaks.'''),
    ]),
    "deps": ("Perbarui dependensi rentan", "Aktifkan Dependabot/Renovate agar pembaruan keamanan otomatis.", [
        ("Perintah", "bash", r'''npm audit fix           # Node.js
pip-audit --fix         # Python
composer update         # PHP
bundle update           # Ruby'''),
    ]),
    "ports": ("Tutup port yang tidak perlu terbuka", "Database dan cache tidak boleh terbuka ke internet.", [
        ("UFW", "bash", r'''sudo ufw default deny incoming
sudo ufw allow 22/tcp && sudo ufw allow 80,443/tcp
sudo ufw enable'''),
        ("Praktik terbaik", "text", r'''- Bind MySQL/PostgreSQL/Redis ke 127.0.0.1 atau jaringan privat.
- Akses admin lewat VPN atau SSH tunnel.'''),
    ]),
}


def guide_keys(findings):
    text = "\n".join(f.get("detail", "") for f in findings)
    return [key for key, rx in GUIDE_RULES if re.search(rx, text)]


def render_guide_md(findings):
    keys = guide_keys(findings)
    if not keys:
        return []
    md = ["", "## Panduan Perbaikan untuk Developer",
          "> Uji setiap perubahan di staging sebelum production, dan simpan laporan ini dengan aman: "
          "isinya detail kerentanan yang hanya boleh dibagikan kepada pemilik/tim keamanan situs."]
    for i, key in enumerate(keys, 1):
        title, note, blocks = GUIDE[key]
        md += ["", f"### {i}. {title}", note]
        for label, lang, code in blocks:
            md += ["", f"**{label}**", f"```{lang}", code, "```"]
    return md


def render_guide_html(findings):
    keys = guide_keys(findings)
    if not keys:
        return ""
    parts = ["<h2>Panduan Perbaikan untuk Developer</h2>",
             "<p class='meta'>Uji setiap perubahan di staging sebelum production. Simpan laporan ini dengan aman dan "
             "bagikan hanya kepada pemilik/tim keamanan situs.</p>"]
    for i, key in enumerate(keys, 1):
        title, note, blocks = GUIDE[key]
        inner = f"<p>{html.escape(note)}</p>"
        for label, _lang, code in blocks:
            inner += f"<h4>{html.escape(label)}</h4><pre>{html.escape(code)}</pre>"
        parts.append(f"<details class='card'><summary class='card-head'>{i}. {html.escape(title)}</summary>"
                     f"<div style='padding:0 16px 12px'>{inner}</div></details>")
    return "\n".join(parts)


def send_webhook(webhook_url, target, findings, duration):
    if not webhook_url.lower().startswith("https://"):
        print("[!] Webhook diabaikan: URL harus diawali https://")
        return
    counts = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for item in findings:
        sev = item.get("severity", "LOW").upper()
        if sev in counts:
            counts[sev] += 1
    text = (
        f"**ModernScan v{VERSION} Security Report**\n"
        f"**Target:** `{target}`\n"
        f"**Durasi:** {duration:.2f}s | **Total Temuan:** {len(findings)}\n"
        f"- CRITICAL: {counts['CRITICAL']}\n- HIGH: {counts['HIGH']}\n"
        f"- MEDIUM: {counts['MEDIUM']}\n- LOW: {counts['LOW']}\n- INFO: {counts['INFO']}"
    )
    payload = json.dumps({"content": text, "text": text}).encode("utf-8")
    req = urllib.request.Request(webhook_url, data=payload,
                                 headers={"Content-Type": "application/json", "User-Agent": f"ModernScan-v{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(f"[+] Webhook terkirim (HTTP {resp.status}).")
    except Exception as exc:
        print(f"[!] Gagal mengirim webhook: {exc}")


def check_ci_threshold(findings, fail_on):
    if not fail_on:
        return
    min_rank = SEVERITY_RANK[fail_on]
    triggered = [f for f in findings if SEVERITY_RANK.get(f.get("severity", "").upper(), 0) >= min_rank]
    if triggered:
        print(f"[!] CI/CD Gate Failed: Ditemukan {len(triggered)} temuan >= {fail_on}.")
        sys.exit(1)


def generate_reports(reports_dir, host, base_url, mode, duration, modules, findings, fmt):
    os.makedirs(reports_dir, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", host or "code")
    base_name = f"report_{safe_host}_{ts}"
    n = 1
    while any(os.path.exists(os.path.join(reports_dir, base_name + ext)) for ext in (".md", ".html", ".json")):
        n += 1
        base_name = f"report_{safe_host}_{ts}_{n}"
    ok_count = sum(1 for m in modules if m["status"] == "OK")
    skip_count = sum(1 for m in modules if m["status"] == "SKIPPED")
    err_count = sum(1 for m in modules if m["status"] == "ERROR")
    md_path = os.path.join(reports_dir, f"{base_name}.md")
    html_path = os.path.join(reports_dir, f"{base_name}.html")
    json_path = os.path.join(reports_dir, f"{base_name}.json")
    created = []
    target_label = f"{host} ({base_url})" if host else "(audit kode / impor laporan Burp)"

    if fmt in ("all", "json"):
        payload = {
            "tool": f"ModernScan v{VERSION}",
            "target": {"host": host, "url": base_url},
            "mode": mode,
            "generated_at": datetime.datetime.now().isoformat(),
            "duration_seconds": duration,
            "summary": {"total_modules": len(modules), "ok": ok_count, "skipped": skip_count,
                        "errors": err_count, "total_findings": len(findings)},
            "findings": findings,
            "modules": modules,
        }
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        created.append(json_path)

    if fmt in ("all", "md"):
        md = [
            f"# ModernScan v{VERSION} Security Report",
            f"- **Target:** {target_label}",
            f"- **Mode:** `{mode}` | **Durasi:** `{duration:.2f}s`",
            f"- **Ringkasan Modul:** Total `{len(modules)}` | OK `{ok_count}` | Skipped `{skip_count}` | Error `{err_count}`",
            f"- **Total Temuan:** `{len(findings)}`",
            "", "## Temuan",
        ]
        if findings:
            for it in findings:
                fix = f"\n  - Saran: {it['fix']}" if it.get("fix") else ""
                md.append(f"- **[{it['severity']}]** `{it['module']}`: {it['detail']}{fix}")
        else:
            md.append("- Tidak ada temuan.")
        md += render_guide_md(findings)
        md += ["", "## Detail Modul"]
        for mod in modules:
            md += [f"### {mod['name']} (`{mod['status']}`, `{mod['duration']}s`)", "```text", mod["output"], "```", ""]
        with open(md_path, "w", encoding="utf-8") as f:
            f.write("\n".join(md))
        created.append(md_path)

    if fmt in ("all", "html"):
        rows = ""
        for it in findings:
            sev = html.escape(it["severity"])
            rows += (f"<tr><td><span class='badge {sev.lower()}'>{sev}</span></td><td>{html.escape(it['module'])}</td>"
                     f"<td>{html.escape(it['detail'])}</td><td>{html.escape(it.get('fix', ''))}</td></tr>")
        if not rows:
            rows = "<tr><td colspan='4'>Tidak ada temuan.</td></tr>"
        cards = ""
        for mod in modules:
            st = mod["status"]
            cls = "ok" if st == "OK" else ("skip" if st == "SKIPPED" else "err")
            cards += f"""
            <div class="card">
              <div class="card-head"><span>{html.escape(mod['name'])}</span>
              <span>{mod['duration']}s <span class="pill {cls}">{html.escape(st)}</span></span></div>
              <pre>{html.escape(mod['output'])}</pre>
            </div>"""
        guide_html = render_guide_html(findings)
        doc = f"""<!DOCTYPE html>
<html lang="id"><head><meta charset="UTF-8">
<title>ModernScan v{VERSION} - {html.escape(host or 'code')}</title>
<style>
  body {{ font-family: Arial, sans-serif; background: #0b1220; color: #e2e8f0; margin: 0; padding: 24px; }}
  h1 {{ color: #38bdf8; margin-bottom: 6px; }}
  .meta {{ color: #94a3b8; margin-bottom: 20px; font-size: 14px; }}
  .stats {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 24px; }}
  .stat-box {{ background: #111c33; border: 1px solid #1e293b; border-radius: 8px; padding: 14px; }}
  .stat-num {{ font-size: 24px; font-weight: bold; color: #38bdf8; }}
  table {{ width: 100%; border-collapse: collapse; background: #111c33; margin-bottom: 24px; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #1e293b; text-align: left; font-size: 13px; vertical-align: top; }}
  th {{ background: #16233d; color: #cbd5e1; }}
  .badge {{ padding: 2px 8px; border-radius: 4px; font-weight: bold; font-size: 11px; }}
  .badge.info {{ background: #475569; color: #fff; }}
  .badge.low {{ background: #3b82f6; color: #fff; }}
  .badge.medium {{ background: #f59e0b; color: #0b1220; }}
  .badge.high {{ background: #ef4444; color: #fff; }}
  .badge.critical {{ background: #7f1d1d; color: #fff; }}
  .card {{ background: #111c33; border: 1px solid #1e293b; border-radius: 8px; margin-bottom: 14px; overflow: hidden; }}
  details.card summary {{ cursor: pointer; }}
  h4 {{ margin: 12px 0 4px; color: #93c5fd; }}
  .card-head {{ display: flex; justify-content: space-between; padding: 12px 16px; background: #16233d; font-weight: bold; }}
  .pill {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; margin-left: 6px; }}
  .pill.ok {{ background: #16a34a; color: #fff; }}
  .pill.skip {{ background: #ca8a04; color: #0b1220; }}
  .pill.err {{ background: #dc2626; color: #fff; }}
  pre {{ margin: 0; padding: 14px 16px; white-space: pre-wrap; word-break: break-word; font-size: 12px; color: #cbd5e1; }}
</style></head>
<body>
  <h1>ModernScan v{VERSION} Security Dashboard</h1>
  <div class="meta">Target: {html.escape(target_label)} | Mode: {html.escape(mode)} | Waktu: {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</div>
  <div class="stats">
    <div class="stat-box"><div class="stat-num">{len(modules)}</div><div>Total Modul</div></div>
    <div class="stat-box"><div class="stat-num">{ok_count}</div><div>Berhasil (OK)</div></div>
    <div class="stat-box"><div class="stat-num">{skip_count}</div><div>Dilewati</div></div>
    <div class="stat-box"><div class="stat-num">{len(findings)}</div><div>Total Temuan</div></div>
    <div class="stat-box"><div class="stat-num">{duration:.1f}s</div><div>Total Durasi</div></div>
  </div>
  <h2>Temuan</h2>
  <table><thead><tr><th>Severity</th><th>Modul</th><th>Detail</th><th>Saran Perbaikan</th></tr></thead>
  <tbody>{rows}</tbody></table>
  {guide_html}
  <h2>Hasil Modul</h2>
  {cards}
</body></html>
"""
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(doc)
        created.append(html_path)
    return created


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="modernscan",
        description=f"ModernScan v{VERSION} - Web Security Audit, Burp/ZAP Integration, Code Audit & DevSecOps Runner")
    p.add_argument("target", nargs="?", default=None, help="Domain atau URL target (opsional bila memakai -l / --code / --burp-import)")
    p.add_argument("-l", "--list", dest="target_list", metavar="FILE", help="File berisi daftar target (1 per baris, # = komentar)")
    p.add_argument("--version", action="version", version=f"ModernScan {VERSION}")
    p.add_argument("-m", "--mode", choices=["fast", "web", "sqlmap", "full"], default="fast",
                   help="fast: wafw00f,whatweb,nmap,sslscan | web: +subfinder,nuclei,nikto,ffuf,wpscan | "
                        "sqlmap | full: semuanya + nmap-vuln,dnsrecon,ZAP")
    p.add_argument("--builtin-only", action="store_true", help="Lewati semua tool eksternal untuk target web")
    p.add_argument("--authorized", action="store_true",
                   help="Konfirmasi Anda berwenang memindai target. WAJIB untuk modul intrusif "
                        "(sqlmap, ffuf, nikto, nuclei, wpscan, nmap-vuln, dnsrecon, ZAP, Burp scan)")
    p.add_argument("--sqlmap", action="store_true", help="Aktifkan sqlmap (butuh --authorized)")
    p.add_argument("--nuclei", action="store_true", help="Aktifkan nuclei (butuh --authorized)")
    p.add_argument("--zap", action="store_true", help="Aktifkan OWASP ZAP baseline via Docker (butuh --authorized)")
    p.add_argument("--sqlmap-level", type=int, default=1, choices=[1, 2, 3, 4, 5])
    p.add_argument("--sqlmap-risk", type=int, default=1, choices=[1, 2, 3])
    p.add_argument("--wordlist", default=None, help="Wordlist kustom untuk ffuf")
    p.add_argument("--wpscan-token", default=os.environ.get("WPSCAN_API_TOKEN"),
                   help="API token wpscan (atau env WPSCAN_API_TOKEN) agar data kerentanan plugin/tema terisi")
    p.add_argument("--proxy", default=None,
                   help="HTTP proxy, mis. Burp Suite: http://127.0.0.1:8080 (modul bawaan + nuclei/ffuf/nikto/wpscan/sqlmap)")
    p.add_argument("--burp-api", metavar="URL", default=None,
                   help="Burp Suite Professional REST API, mis. http://127.0.0.1:1337 (butuh --authorized)")
    p.add_argument("--burp-key", default=os.environ.get("BURP_API_KEY"), help="API key Burp REST API (atau env BURP_API_KEY)")
    p.add_argument("--burp-import", action="append", default=[], metavar="XML",
                   help="Impor hasil Burp (Report issues -> XML) ke laporan; boleh diulang")
    p.add_argument("--code", metavar="PATH", default=None,
                   help="Audit source code lokal: gitleaks (secret), trivy (dependensi/IaC), semgrep (SAST)")
    p.add_argument("--no-dns", action="store_true", help="Lewati cek SPF/DMARC (query ke Cloudflare DNS-over-HTTPS)")
    p.add_argument("--cookie", default=None, help="Session cookie untuk authenticated scan")
    p.add_argument("--header", action="append", default=[], help="Custom header (format: 'Nama: Nilai')")
    p.add_argument("-t", "--threads", type=int, default=5, help="Jumlah worker paralel")
    p.add_argument("--timeout", type=int, default=10, help="Timeout koneksi HTTP modul bawaan (detik)")
    p.add_argument("--tool-timeout", type=int, default=300, help="Timeout per tool eksternal (detik)")
    p.add_argument("-f", "--format", choices=["all", "html", "md", "json"], default="all", help="Format laporan")
    p.add_argument("-o", "--reports-dir", "--output-dir", dest="reports_dir", default="reports", help="Folder laporan")
    p.add_argument("--webhook", default=None, help="URL Webhook Discord/Slack (https)")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=None,
                   help="Exit code 1 (CI/CD gate) jika ada temuan >= level ini; exit 2 jika target tak terjangkau")
    p.add_argument("--no-color", action="store_true", help="Nonaktifkan warna ANSI")
    args = p.parse_args(argv)
    if not (args.target or args.target_list or args.code or args.burp_import):
        p.error("Berikan target, -l FILE, --code PATH, atau --burp-import XML")
    if args.proxy and not re.match(r"^https?://\S+$", args.proxy):
        p.error("--proxy harus berformat http://host:port")
    if args.burp_api and not re.match(r"^https?://\S+$", args.burp_api):
        p.error("--burp-api harus berformat http://host:port")
    return args


INTRUSIVE_MSG = "Modul intrusif dilewati: tambahkan --authorized untuk mengonfirmasi Anda berwenang memindai target ini."


class Color:
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    MAGENTA = "\033[95m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"

    @classmethod
    def disable(cls):
        for attr in ("CYAN", "GREEN", "YELLOW", "RED", "MAGENTA", "BOLD", "DIM", "RESET"):
            setattr(cls, attr, "")


def print_summary(findings):
    shown = [f for f in findings if f["severity"] != "INFO"]
    if not shown:
        print(f"{Color.GREEN}[+] Tidak ada temuan LOW ke atas.{Color.RESET}")
        return
    print(f"\n{Color.YELLOW}{Color.BOLD}=== Ringkasan Temuan ({len(shown)}) ==={Color.RESET}")
    for f in shown[:40]:
        col = Color.RED if f["severity"] in ("CRITICAL", "HIGH") else Color.YELLOW if f["severity"] == "MEDIUM" else Color.CYAN
        print(f"  {col}[{f['severity']:<8}]{Color.RESET} {f['detail']}")
    if len(shown) > 40:
        print(f"  ... dan {len(shown) - 40} lainnya (lihat laporan)")


def build_builtin_tasks(args, host, base_url, scheme, port, custom_headers):
    t = args.timeout
    tasks = [
        ("headers", lambda: check_http_basics(host, base_url, timeout=t, custom_headers=custom_headers)),
        ("ssl", lambda: check_ssl_tls(host, port, scheme, timeout=t)),
        ("cors", lambda: check_cors_methods(base_url, timeout=t, custom_headers=custom_headers)),
        ("paths", lambda: check_sensitive_paths(base_url, timeout=min(t, 8), custom_headers=custom_headers)),
    ]
    if not args.no_dns:
        tasks.append(("dns", lambda: check_email_dns(host)))
    return tasks


def build_external_tasks(args, host, base_url, scheme, port, custom_headers, techs):
    tasks, tt, px = [], args.tool_timeout, args.proxy
    domain = registrable_domain(host)

    def gate(name, runner):
        return runner if args.authorized else (lambda: skipped(name, INTRUSIVE_MSG))

    def need_domain(name, runner):
        return runner if domain else (lambda: skipped(name, "Target berupa IP/hostname lokal; modul domain dilewati."))

    web_like = args.mode in ("fast", "web", "full")
    if web_like:
        tasks.append(("waf", lambda: run_external_tool("WAF Detection (wafw00f)", ["wafw00f", base_url], timeout=min(tt, 120))))
        tasks.append(("whatweb", lambda: run_external_tool(
            "Tech Stack (whatweb)", ["whatweb", "-a", "1", "--color=never", base_url], timeout=tt)))
        tasks.append(("nmap", lambda: run_external_tool(
            "Nmap Top 100 Ports & Services", ["nmap", "-sV", "--top-ports", "100", "-T4", "--open", host],
            timeout=tt, parser=parse_nmap)))
        if scheme == "https":
            sslt = host if port == 443 else f"{host}:{port}"
            tasks.append(("sslscan", lambda: run_external_tool(
                "SSL/TLS Deep Audit (sslscan)", ["sslscan", "--no-colour", sslt], timeout=tt, parser=parse_sslscan)))
    if args.mode in ("web", "full"):
        tasks.append(("subfinder", need_domain("Subdomain Recon (subfinder)", lambda: run_external_tool(
            "Subdomain Recon (subfinder)", ["subfinder", "-d", domain, "-silent"], timeout=tt,
            parser=parse_subfinder, raw=False))))
        tasks.append(("nikto", gate("Web Server Scan (nikto)", lambda: run_external_tool(
            "Web Server Scan (nikto)",
            ["nikto", "-h", base_url, "-Tuning", "123bde", "-nointeractive", "-maxtime", "90s"]
            + (["-useproxy", px] if px else []), timeout=min(tt, 180)))))

        def _ffuf():
            wl = pick_wordlist(args.wordlist)
            if not wl:
                return skipped("Directory Fuzzing (ffuf)",
                               "Wordlist tidak ditemukan. Pasang paket 'dirb'/'seclists' atau berikan --wordlist.")
            cmd = ["ffuf", "-u", f"{base_url.rstrip('/')}/FUZZ", "-w", wl, "-mc", "200,204,301,302,307,401,403",
                   "-t", "20", "-s", "-ac"] + (["-x", px] if px else [])
            return run_external_tool("Directory Fuzzing (ffuf)", cmd, timeout=min(tt, 180))
        tasks.append(("ffuf", gate("Directory Fuzzing (ffuf)", _ffuf)))

        if "WordPress" in techs:
            def _wpscan():
                cmd = ["wpscan", "--url", base_url, "--enumerate", "vp,vt,u", "--no-banner",
                       "--disable-tls-checks", "--format", "json"]
                if args.wpscan_token:
                    cmd += ["--api-token", args.wpscan_token]
                if px:
                    cmd += ["--proxy", px]
                return run_external_tool("WordPress Audit (wpscan)", cmd, timeout=tt, parser=parse_wpscan, raw=False,
                                         hint="Pasang wpscan (gem install wpscan / apt install wpscan).")
            tasks.append(("wpscan", gate("WordPress Audit (wpscan)", _wpscan)))
    if args.nuclei or args.mode in ("web", "full"):
        tasks.append(("nuclei", gate("Template Vulnerability Scan (nuclei)", lambda: run_external_tool(
            "Template Vulnerability Scan (nuclei)",
            ["nuclei", "-u", base_url, "-severity", "low,medium,high,critical", "-jsonl", "-silent",
             "-rate-limit", "50", "-timeout", "10"] + (["-proxy", px] if px else []),
            timeout=tt, parser=parse_nuclei, raw=False,
            hint="Pasang nuclei: https://github.com/projectdiscovery/nuclei"))))
    if args.sqlmap or args.mode in ("sqlmap", "full"):
        tasks.append(("sqlmap", gate("SQL Injection Audit (sqlmap)", lambda: run_sqlmap_module(
            base_url, cookie=args.cookie, extra_headers=custom_headers,
            level=args.sqlmap_level, risk=args.sqlmap_risk, timeout=tt))))
    if args.mode == "full":
        tasks.append(("nmap-vuln", gate("Nmap Vulnerability Scripts", lambda: run_external_tool(
            "Nmap Vulnerability Scripts", ["nmap", "-sV", "--script", "vuln", "-T4", host], timeout=tt,
            parser=lambda o: parse_nmap(o) + parse_nmap_vuln(o)))))
        tasks.append(("dnsrecon", need_domain("DNS Recon (dnsrecon)", gate("DNS Recon (dnsrecon)", lambda: run_external_tool(
            "DNS Recon (dnsrecon)", ["dnsrecon", "-d", domain], timeout=tt, parser=parse_dnsrecon)))))
    if args.zap or args.mode == "full":
        tasks.append(("zap", gate("Baseline Scan (OWASP ZAP via Docker)", lambda: run_zap_baseline(base_url, timeout=max(tt, 300)))))
    if args.burp_api:
        tasks.append(("burp-api", gate(M_BURP_API, lambda: run_burp_scan(
            args.burp_api, args.burp_key, base_url, timeout=max(tt, 300)))))
    return tasks


def build_offline_tasks(args):
    tasks = []
    if args.code:
        path = os.path.abspath(args.code)
        if not os.path.isdir(path):
            tasks.append(("code", lambda: skipped("Code Audit", f"Folder tidak ditemukan: {path}")))
        else:
            tt = args.tool_timeout
            tasks.append(("gitleaks", lambda: run_gitleaks(path, timeout=tt)))
            tasks.append(("trivy", lambda: run_external_tool(
                "Dependency/IaC/Secret Scan (trivy)",
                ["trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln,secret,misconfig", path],
                timeout=tt, parser=parse_trivy, raw=False, hint="Pasang trivy: https://trivy.dev")))
            tasks.append(("semgrep", lambda: run_external_tool(
                "SAST (semgrep)",
                ["semgrep", "scan", "--config", "auto", "--json", "--quiet", "--metrics", "off", path],
                timeout=max(tt, 600), parser=parse_semgrep, raw=False, hint="Pasang: pip install semgrep")))
    for i, path in enumerate(args.burp_import):
        tasks.append((f"burp-import-{i}", lambda p=path: import_burp_report(p)))
    return tasks


def execute(tasks, threads):
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        future_to_key = {pool.submit(fn): key for key, fn in tasks}
        for fut in concurrent.futures.as_completed(future_to_key):
            key = future_to_key[fut]
            try:
                results[key] = fut.result()
            except Exception as exc:  # satu modul gagal tidak boleh menjatuhkan seluruh scan
                results[key] = {"name": key, "status": "ERROR", "duration": 0.0,
                                "output": f"{type(exc).__name__}: {exc}", "findings": []}
            r = results[key]
            col = Color.GREEN if r["status"] == "OK" else Color.YELLOW if r["status"] == "SKIPPED" else Color.RED
            print(f"  {col}[{r['status']:<7}]{Color.RESET} {r['name']} {Color.DIM}({r.get('duration', 0)}s){Color.RESET}")
    return [results[k] for k, _ in tasks]


def finalize(args, host, base_url, modules, t_start):
    findings, seen = [], set()
    for mod in modules:
        for f in mod.get("findings", []):
            key = (f["severity"], f["module"], f["detail"])
            if key not in seen:
                seen.add(key)
                findings.append(f)
    findings.sort(key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))
    total = round(time.time() - t_start, 2)
    reports = generate_reports(args.reports_dir, host, base_url, args.mode, total, modules, findings, args.format)
    print_summary(findings)
    print(f"\n{Color.GREEN}{Color.BOLD}[+] Selesai dalam {total:.2f}s | Total temuan: {len(findings)}{Color.RESET}")
    for rp in reports:
        print(f"    -> {rp}")
    if args.webhook:
        send_webhook(args.webhook, base_url or "audit kode / impor laporan", findings, total)
    return findings


def scan_web_target(args, raw_target, custom_headers):
    host, base_url, scheme, port = normalize_target(raw_target)
    print(f"\n{Color.BOLD}Target:{Color.RESET} {host} ({base_url}) | Mode: {args.mode}"
          + (f" | Proxy: {args.proxy}" if args.proxy else ""))
    print("-" * 65)
    t_start = time.time()
    print(f"{Color.CYAN}[*]{Color.RESET} Fase 1: modul bawaan")
    modules = execute(build_builtin_tasks(args, host, base_url, scheme, port, custom_headers), args.threads)
    techs = set()
    for m in modules:
        techs.update(m.get("techs", []))
    if techs:
        print(f"{Color.MAGENTA}[i]{Color.RESET} Teknologi terdeteksi: {', '.join(sorted(techs))}")
    if not args.builtin_only:
        ext = build_external_tasks(args, host, base_url, scheme, port, custom_headers, techs)
        if ext:
            print(f"{Color.CYAN}[*]{Color.RESET} Fase 2: tool eksternal")
            modules += execute(ext, args.threads)
    findings = finalize(args, host, base_url, modules, t_start)
    reachable = not any(m["name"] == M_HTTP and m["status"] == "ERROR" for m in modules)
    return findings, reachable


def scan_offline(args):
    print(f"\n{Color.BOLD}Audit kode / impor laporan{Color.RESET}")
    print("-" * 65)
    t_start = time.time()
    modules = execute(build_offline_tasks(args), args.threads)
    return finalize(args, None, None, modules, t_start)


def collect_targets(args):
    targets = [args.target] if args.target else []
    if args.target_list:
        if not os.path.isfile(args.target_list):
            print(f"{Color.RED}[!] File target tidak ditemukan: {args.target_list}{Color.RESET}")
            sys.exit(2)
        with open(args.target_list, encoding="utf-8") as f:
            targets += [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    seen, uniq = set(), []
    for t in targets:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


def main(argv=None):
    args = parse_args(argv)
    if args.no_color or not sys.stdout.isatty():
        Color.disable()
    CONFIG["proxy"] = args.proxy
    print(f"{Color.CYAN}{Color.BOLD}=== ModernScan v{VERSION} | Audit keamanan untuk developer ==={Color.RESET}")
    print("Gunakan hanya pada sistem milik sendiri atau dengan izin tertulis.")

    custom_headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            custom_headers[k.strip()] = v.strip()
    if args.cookie and "cookie" not in {k.lower() for k in custom_headers}:
        custom_headers["Cookie"] = args.cookie

    all_findings, rows, unreachable, ran_any = [], [], False, False
    targets = collect_targets(args)
    try:
        for raw in targets:
            try:
                findings, reachable = scan_web_target(args, raw, custom_headers)
            except ValueError as exc:
                print(f"{Color.RED}[!] {exc}{Color.RESET}")
                unreachable = True
                continue
            ran_any = True
            unreachable = unreachable or not reachable
            all_findings += findings
            rows.append((raw, findings, reachable))
        if args.code or args.burp_import:
            ran_any = True
            all_findings += scan_offline(args)
    except KeyboardInterrupt:
        print(f"\n{Color.YELLOW}[!] Dihentikan oleh pengguna.{Color.RESET}")
        sys.exit(130)

    if len(rows) > 1:
        print(f"\n{Color.BOLD}=== Ringkasan semua target ==={Color.RESET}")
        for raw, findings, reachable in rows:
            c = {s: sum(1 for f in findings if f["severity"] == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
            flag = "" if reachable else "  [TIDAK TERJANGKAU]"
            print(f"  {raw:<40} C:{c['CRITICAL']} H:{c['HIGH']} M:{c['MEDIUM']} L:{c['LOW']}{flag}")

    check_ci_threshold(all_findings, args.fail_on)
    if unreachable and (args.fail_on or not ran_any):
        print(f"{Color.RED}[!] Target tidak valid/tidak terjangkau; scan tidak dianggap lolos (exit 2).{Color.RESET}")
        sys.exit(2)


if __name__ == "__main__":
    main()
