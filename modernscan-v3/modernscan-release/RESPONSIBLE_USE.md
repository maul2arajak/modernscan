# Penggunaan yang Bertanggung Jawab

ModernScan dibuat agar **developer dan pemilik situs bisa menemukan dan menutup celah sebelum diserang**.

## Aturan dasar
1. **Izin dulu.** Pindai hanya sistem milik Anda atau yang memberi izin tertulis (lingkup, tanggal, kontak darurat).
2. **Mulai dari staging**, bukan production. Modul intrusif (sqlmap, nuclei, ffuf, ZAP, Burp scan) bisa membebani server dan mengisi database dengan data uji.
3. **Flag `--authorized`** adalah pengingat sadar: Anda menyatakan berwenang. Jangan dipasang otomatis di skrip yang menyasar domain orang lain.
4. **Jangan eksploitasi lebih jauh.** Cukup buktikan celah ada. Jangan mengunduh data pengguna, menyimpan kredensial, atau mengubah data.
5. **Laporan itu rahasia.** Isinya peta celah. Simpan terenkripsi, bagikan hanya ke pemilik/tim keamanan, dan hapus bila tidak diperlukan.

## Bila Anda menemukan celah di situs milik orang lain
- Jangan eksploitasi dan jangan publikasikan.
- Cari `/.well-known/security.txt` atau kontak keamanan situs, lalu laporkan secara privat dengan bukti minimal dan langkah perbaikan.
- Beri waktu wajar untuk memperbaiki (umumnya 90 hari) sebelum membahasnya di publik.
- Di Indonesia, laporan juga bisa disampaikan lewat BSSN (bssn.go.id) bila pemilik tidak merespons.

## Bila Anda yang menerima laporan
Ucapkan terima kasih, perbaiki, dan pasang `security.txt` agar pelapor tahu ke mana harus mengirim.
