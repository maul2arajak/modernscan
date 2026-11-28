#!/usr/bin/env bash
# Memasang tool eksternal opsional untuk ModernScan (Kali/Debian/Ubuntu).
# ModernScan tetap berjalan tanpa tool ini (modul bawaan hanya butuh Python 3.9+).
set -u
echo "[*] Memasang tool via apt (satu per satu; yang tidak tersedia dilewati)"
sudo apt-get update
for p in nmap nikto sqlmap ffuf wafw00f whatweb sslscan subfinder nuclei wpscan dnsrecon dirb; do
  sudo apt-get install -y "$p" >/dev/null 2>&1 && echo "  [OK]   $p" || echo "  [SKIP] $p (tidak ada di repo distro ini)"
done

echo "[*] semgrep (SAST)"
if command -v pipx >/dev/null 2>&1; then pipx install semgrep || true; else python3 -m pip install --user semgrep || true; fi

if command -v go >/dev/null 2>&1; then
  echo "[*] nuclei, subfinder, gitleaks via go install (jika belum ada)"
  command -v nuclei    >/dev/null || go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest || true
  command -v subfinder >/dev/null || go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest || true
  command -v gitleaks  >/dev/null || go install github.com/gitleaks/gitleaks/v8@latest || true
  echo "    Pastikan \$(go env GOPATH)/bin ada di PATH"
fi

echo
echo "[i] Manual: trivy    -> https://trivy.dev/latest/getting-started/installation/"
echo "[i] Manual: Docker   -> https://docs.docker.com/engine/install/  (untuk OWASP ZAP)"
echo "[i] Manual: Burp     -> https://portswigger.net/burp  (REST API hanya di edisi Professional)"
echo "[i] Setelah nuclei terpasang: nuclei -update-templates"
