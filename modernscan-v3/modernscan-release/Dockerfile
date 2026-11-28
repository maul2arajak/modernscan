# Image berbasis Kali agar tool pentest tersedia. (Belum diuji build di lingkungan pembuat.)
FROM kalilinux/kali-rolling
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && \
    for p in python3 nmap nikto sqlmap ffuf wafw00f whatweb sslscan subfinder nuclei wpscan dnsrecon dirb; do \
      apt-get install -y --no-install-recommends "$p" || echo "[!] paket $p tidak tersedia, dilewati"; \
    done && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY modernscan.py .
ENTRYPOINT ["python3", "/app/modernscan.py"]
CMD ["--help"]
