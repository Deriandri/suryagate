package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"testing"
	"time"
)

func sign(t *testing.T, priv ed25519.PrivateKey, ctx []byte, at time.Time) []byte {
	t.Helper()
	p := make([]byte, payloadLen)
	binary.BigEndian.PutUint64(p[0:8], uint64(at.Unix()))
	if _, err := rand.Read(p[8:24]); err != nil {
		t.Fatal(err)
	}
	msg := append(append([]byte{}, p[0:24]...), ctx...)
	copy(p[24:], ed25519.Sign(priv, msg))
	return p
}

func TestVerifyIdent(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := newVerifier(pub)
	if err != nil {
		t.Fatal(err)
	}
	g := &gate{v: v}

	line := identPrefix + hex.EncodeToString(sign(t, priv, sshProofContext(), time.Now())) + "\r\n"
	if err := g.verifyIdent(line); err != nil {
		t.Fatalf("bukti sah ditolak: %v", err)
	}
	if err := g.verifyIdent(line); err == nil {
		t.Fatal("replay harus ditolak")
	}
	if err := g.verifyIdent("SSH-2.0-OpenSSH_9.6\r\n"); err == nil {
		t.Fatal("ident biasa tidak boleh lolos")
	}
	other := identPrefix + hex.EncodeToString(sign(t, priv, make([]byte, 32), time.Now()))
	if err := g.verifyIdent(other); err == nil {
		t.Fatal("konteks lain harus ditolak")
	}
	old := identPrefix + hex.EncodeToString(sign(t, priv, sshProofContext(), time.Now().Add(-10*time.Minute)))
	if err := g.verifyIdent(old); err == nil {
		t.Fatal("timestamp kedaluwarsa harus ditolak")
	}
	_, other2, _ := ed25519.GenerateKey(rand.Reader)
	forged := identPrefix + hex.EncodeToString(sign(t, other2, sshProofContext(), time.Now()))
	if err := g.verifyIdent(forged); err == nil {
		t.Fatal("kunci lain harus ditolak")
	}
}
