# suryagate

Gerbang `suryaperif` untuk SSH: akun SSH server bawaan SuryaTunnel hanya bisa dipakai di aplikasi
SuryaTunnel. Dipasang dan dikendalikan oleh autoscript (`suryagate-ctl`, menu Features > 21).

- Kode: `main.go` (hanya library standar Go). Tes: `main_test.go`.
- Push ke `main` -> workflow `release` membangun dan mempublikasikan Release `latest`.
- Unduh: `https://github.com/<user>/suryagate/releases/latest/download/suryagate`
