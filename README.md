# suryagate

Gerbang **alwachek** untuk SSH: akun SSH server bawaan SuryaTunnel hanya bisa dipakai di aplikasi
SuryaTunnel. Dipasang dan dikendalikan oleh autoscript (`suryagate-ctl`, menu m-ftr > 23).

`alwachek` terpisah dari `suryaperif` SlowDNS: pasangan kunci sendiri, jadi tidak mempengaruhi
server SlowDNS dan pelanggannya.

- Kode: `main.go` (hanya library standar Go). Tes: `main_test.go`.
- Buat kunci: `suryagate genkey` (atau lewat menu gerbang). Private -> secret `ALWACHEK_PRIVKEY`
  di repo aplikasi, public -> VPS (`/etc/suryagate/app.pub`).
- Push ke `main` -> workflow `release` membangun dan mempublikasikan Release `latest`.
- Unduh: `https://github.com/Deriandri/suryagate/releases/latest/download/suryagate`
