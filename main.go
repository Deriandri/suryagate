// suryagate: gerbang "alwachek" untuk SSH (akun server bawaan SuryaTunnel).
//
// Letaknya di depan SSH. Baris pertama koneksi (ident klien SSH) dibaca. Kalau membawa bukti
// alwachek yang sah (timestamp 8 + nonce 16 + tanda tangan Ed25519 64 byte, ditulis hex,
// ditandatangani private key alwachek di app SuryaTunnel), koneksi diteruskan ke SSH KHUSUS akun bawaan
// (-proof-upstream, hanya group stbuiltin). Selain itu diteruskan ke SSH biasa (-default-upstream)
// yang MENOLAK akun bawaan, jadi pelanggan lain tidak terganggu.
//
// alwachek TERPISAH dari suryaperif SlowDNS: pasangan kunci sendiri (buat dengan `suryagate genkey`).
// Public key (64 hex) dibaca dari -pubkey-file. Hanya library standar Go.
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	identPrefix = "SSH-2.0-SuryaTunnel alw1:"
	payloadLen  = 8 + 16 + 64
	maxSkew     = 120 * time.Second
)

// alwachekContext harus sama dengan alwachekContext() di go/suryacore/alwachek.go (app).
func alwachekContext() []byte {
	h := sha256.Sum256([]byte("alwachek-v1"))
	return h[:]
}

// verifier memeriksa bukti dan menolak nonce yang sudah pernah dipakai (anti replay).
type verifier struct {
	pub  ed25519.PublicKey
	mu   sync.Mutex
	seen map[[16]byte]time.Time
	now  func() time.Time
}

func newVerifier(pub []byte) (*verifier, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("public key harus 32 byte (64 hex)")
	}
	return &verifier{pub: ed25519.PublicKey(pub), seen: map[[16]byte]time.Time{}, now: time.Now}, nil
}

func (v *verifier) verify(payload, ctx []byte) error {
	if len(payload) != payloadLen {
		return errors.New("panjang bukti salah")
	}
	now := v.now()
	ts := time.Unix(int64(binary.BigEndian.Uint64(payload[0:8])), 0)
	if d := now.Sub(ts); d > maxSkew || d < -maxSkew {
		return errors.New("timestamp di luar batas")
	}
	msg := make([]byte, 0, 24+len(ctx))
	msg = append(msg, payload[0:24]...)
	msg = append(msg, ctx...)
	if !ed25519.Verify(v.pub, msg, payload[24:payloadLen]) {
		return errors.New("tanda tangan tidak valid")
	}
	var nonce [16]byte
	copy(nonce[:], payload[8:24])
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.seen) > 4096 {
		for k, t := range v.seen {
			if now.Sub(t) > 2*maxSkew {
				delete(v.seen, k)
			}
		}
	}
	if _, dup := v.seen[nonce]; dup {
		return errors.New("nonce sudah dipakai (replay)")
	}
	v.seen[nonce] = now
	return nil
}

type gate struct {
	v         *verifier
	defaultUp string
	proofUp   string
	firstWait time.Duration
	quiet     bool
	verbose   bool
}

// describeFirst meringkas baris pertama klien untuk log diagnosa (bukti tidak dicetak utuh).
func describeFirst(b []byte) string {
	if len(b) == 0 {
		return "(kosong)"
	}
	if strings.HasPrefix(string(b), identPrefix) {
		return fmt.Sprintf("alw1 len=%d", len(b))
	}
	if len(b) > 40 {
		b = b[:40]
	}
	return fmt.Sprintf("%q", string(b))
}

// verifyIdent memeriksa satu baris ident klien. nil = bukti sah.
func (g *gate) verifyIdent(line string) error {
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, identPrefix) {
		return errors.New("tanpa bukti")
	}
	payload, err := hex.DecodeString(strings.TrimPrefix(line, identPrefix))
	if err != nil {
		return errors.New("bukti bukan hex")
	}
	return g.v.verify(payload, alwachekContext())
}

func (g *gate) handle(c net.Conn) {
	defer c.Close()

	started := time.Now()
	br := bufio.NewReaderSize(c, 1024)
	_ = c.SetReadDeadline(time.Now().Add(g.firstWait))
	// Klien SSH biasanya langsung mengirim ident. Kalau tidak ada data sampai batas waktu
	// (klien yang menunggu banner server dulu), tetap diteruskan ke SSH biasa.
	// Klien gaya payload/injector bisa mengirim baris pembuka sebelum ident ("HTTP/1.0 200 ..." + baris
	// kosong). Baris itu dilewati (maks 4) supaya ident tetap terbaca sebagai baris pertama.
	var pre []byte
	var line []byte
	var rerr error
	for i := 0; ; i++ {
		line, rerr = br.ReadSlice('\n')
		t := strings.TrimSpace(string(line))
		if rerr == nil && i < 4 && (t == "" || strings.HasPrefix(t, "HTTP/")) {
			pre = append(pre, line...)
			continue
		}
		break
	}
	_ = c.SetReadDeadline(time.Time{})
	first := append([]byte(nil), line...)

	upstream := g.defaultUp
	verdict := "biasa"
	if rerr == nil {
		if err := g.verifyIdent(string(first)); err == nil {
			upstream = g.proofUp
			verdict = "bawaan"
		} else if !g.quiet && strings.HasPrefix(string(first), identPrefix) {
			log.Printf("bukti ditolak dari %s: %v", c.RemoteAddr(), err)
		}
	}

	if g.verbose {
		log.Printf("conn %s: first=%s err=%v waited=%v -> %s (%s)",
			c.RemoteAddr(), describeFirst(first), rerr, time.Since(started).Round(time.Millisecond), verdict, upstream)
	}
	u, err := net.DialTimeout("tcp", upstream, 10*time.Second)
	if err != nil {
		if !g.quiet {
			log.Printf("gagal konek upstream %s (%s): %v", upstream, verdict, err)
		}
		return
	}
	defer u.Close()
	// Bukti sah -> sshd bawaan menolak baris non-"SSH-" sebelum ident, jadi baris pembuka dibuang.
	// Jalur biasa: diteruskan apa adanya (perilaku lama).
	if verdict != "bawaan" && len(pre) > 0 {
		if _, err := u.Write(pre); err != nil {
			return
		}
	}
	if len(first) > 0 {
		if _, err := u.Write(first); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(u, br) // br: sisa data yang sudah terbaca + koneksi klien
		if tc, ok := u.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, u)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func loadVerifier(pubFile string) (*verifier, error) {
	b, err := os.ReadFile(pubFile)
	if err != nil {
		return nil, err
	}
	pub, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, errors.New("isi pubkey-file bukan hex")
	}
	return newVerifier(pub)
}

// genkey membuat pasangan kunci alwachek baru: private (128 hex, untuk secret ALWACHEK_PRIVKEY
// di repo aplikasi) dan public (64 hex, untuk /etc/suryagate/app.pub).
func genkey() {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("suryagate: %v", err)
	}
	fmt.Printf("PRIVATE=%s\nPUBLIC=%s\n", hex.EncodeToString(priv), hex.EncodeToString(pub))
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "genkey" {
		genkey()
		return
	}
	listen := flag.String("listen", "127.0.0.1:2200", "alamat yang didengarkan gerbang")
	defaultUp := flag.String("default-upstream", "127.0.0.1:22", "SSH biasa (menolak akun bawaan)")
	proofUp := flag.String("proof-upstream", "127.0.0.1:2290", "SSH khusus akun bawaan (hanya group stbuiltin)")
	pubFile := flag.String("pubkey-file", "/etc/suryagate/app.pub", "file berisi public key app (64 hex)")
	wait := flag.Duration("first-wait", 3*time.Second, "batas tunggu ident klien sebelum diteruskan ke SSH biasa")
	quiet := flag.Bool("quiet", false, "kurangi log")
	verbose := flag.Bool("verbose", false, "log tiap koneksi (diagnosa): baris pertama, lama tunggu, tujuan")
	flag.Parse()

	v, err := loadVerifier(*pubFile)
	if err != nil {
		log.Fatalf("suryagate: %v", err)
	}
	g := &gate{v: v, defaultUp: *defaultUp, proofUp: *proofUp, firstWait: *wait, quiet: *quiet, verbose: *verbose}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("suryagate: %v", err)
	}
	log.Printf("suryagate: %s -> biasa %s | bawaan %s", *listen, *defaultUp, *proofUp)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go g.handle(c)
	}
}
