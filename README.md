[README.md](https://github.com/user-attachments/files/35558098/README.md)
# ModernScan v3.0

Audit keamanan web untuk developer: modul bawaan Python, integrasi **Burp Suite** dan **OWASP ZAP**,
audit source code, dan gerbang CI/CD. Setiap temuan disertai **saran perbaikan** dan laporan berisi
**panduan konfigurasi siap salin** (Nginx, Apache, Express, Django, Laravel, PHP).

> Gunakan hanya pada sistem milik sendiri atau dengan izin tertulis. Baca [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).
> Modul intrusif hanya berjalan bila Anda menambahkan `--authorized`.

Dikembangkan dari ModernScan v2.0 karya Maulana Dwi Febrian Arajak (MIT).

## Mulai cepat

```bash
python3 modernscan.py https://website-anda.com                 # modul bawaan + tool ringan
python3 modernscan.py https://website-anda.com --builtin-only  # tanpa tool eksternal
python3 modernscan.py -l targets.txt --mode web --authorized   # banyak target
python3 modernscan.py --code ./proyek-anda                     # audit source code
```

## Alur kerja dengan Burp Suite

| Cara | Edisi Burp | Perintah |
|---|---|---|
| **1. Proxy**: semua request ModernScan muncul di *Proxy > HTTP history* Burp, siap dipakai Repeater/Scanner | Community & Pro | `--proxy http://127.0.0.1:8080` |
| **2. Impor hasil**: gabungkan temuan Burp (*Report issues > XML*) dengan temuan lain dalam satu laporan | Pro | `--burp-import burp.xml` |
| **3. REST API**: ModernScan memicu scan Burp dan membaca hasilnya otomatis | Pro | `--burp-api http://127.0.0.1:1337 --burp-key KUNCI --authorized` |

Saran: matikan *intercept* di Burp saat memakai `--proxy`. Scanner bawaan Burp hanya ada di edisi
Professional; pengguna Community bisa memakai **OWASP ZAP** (`--zap`, gratis, via Docker).
Cuplikan XML yang berisi deklarasi `ENTITY` ditolak demi keamanan.

## Yang diperiksa

**Bawaan (Python):** security headers & CSP, cookie, deteksi teknologi, mixed content & SRI,
sertifikat TLS & TLS 1.0/1.1, redirect HTTP→HTTPS, CORS & metode HTTP, file sensitif
(`.env`, `.git`, dump DB, phpinfo, actuator, ...) dengan validasi isi agar tidak salah deteksi pada SPA,
`security.txt`, SPF & DMARC (DNS-over-HTTPS Cloudflare; matikan dengan `--no-dns`).

**Tool eksternal** (opsional, `./install_tools.sh`; yang belum terpasang otomatis `SKIPPED`):

| Tool | Fungsi | Mode | Perlu `--authorized` |
|---|---|---|---|
| wafw00f, whatweb | WAF dan tech stack | fast+ | tidak |
| nmap | port berisiko (DB, Redis, RDP, ...) | fast+ | tidak |
| sslscan | protokol/cipher lemah, Heartbleed | fast+ | tidak |
| subfinder | enumerasi subdomain (pasif) | web+ | tidak |
| nuclei | template kerentanan/misconfig | web+ / `--nuclei` | **ya** |
| nikto, ffuf | web server scan, fuzzing direktori | web+ | **ya** |
| wpscan | plugin/tema/user WordPress (hanya bila WordPress terdeteksi) | web+ | **ya** |
| sqlmap | SQL injection | `--sqlmap` / full | **ya** |
| nmap `--script vuln`, dnsrecon | CVE layanan, zone transfer | full | **ya** |
| OWASP ZAP | baseline scan via Docker | `--zap` / full | **ya** |
| Burp Pro | scan via REST API | `--burp-api` | **ya** |
| gitleaks, trivy, semgrep | secret, dependensi/IaC, SAST (`--code`) | - | tidak |

Untuk data kerentanan plugin/tema, wpscan butuh API token: `--wpscan-token` atau env `WPSCAN_API_TOKEN`.

## Mode

`fast` (default), `web`, `sqlmap`, `full`. Tambahan: `--nuclei`, `--zap`, `--sqlmap`, `--proxy`, `--cookie`, `--header`.

## CI/CD

```bash
python3 modernscan.py https://staging.contoh.com --authorized --fail-on HIGH --webhook "https://discord.com/api/webhooks/..."
```

Exit code: `0` lolos, `1` ada temuan >= `--fail-on`, `2` target tidak valid/tidak terjangkau, `130` dihentikan.
Workflow GitHub Actions ada di `.github/workflows/modernscan-ci.yml` (tes, audit kode, dan audit web bila
variable `TARGET_URL` diisi; laporan diunggah sebagai artifact).

## Docker

```bash
docker build -t modernscan .
docker run --rm -v "$PWD/reports:/app/reports" modernscan https://website-anda.com --authorized
```

## Tes

```bash
python3 -m unittest discover -s tests -v
```

## Batasan yang jujur

- Ini **pemindai otomatis**, bukan pengganti pentest manual. Logika bisnis, otorisasi antar-user, dan rantai
  eksploitasi tetap perlu diuji manusia (misalnya dengan Burp Repeater/Intruder).
- Integrasi Burp REST API, ZAP, nuclei, trivy, semgrep, gitleaks, wpscan, sslscan, subfinder diuji dengan
  server tiruan dan contoh output; belum diuji pada setiap versi tool aslinya. Laporkan bila format berbeda.
- Dockerfile belum diuji build.
- Pemindaian bawaan tidak memverifikasi sertifikat saat mengambil halaman (agar situs bermasalah tetap terbaca);
  validitas sertifikat dilaporkan terpisah oleh modul TLS. Pemeriksaan TLS dan DNS tidak lewat `--proxy`.
