package stealthl3

import (
	"bytes"
	"testing"
)

func TestDeriveAEADAndKeys(t *testing.T) {
	if _, _, err := deriveAEAD(""); err == nil {
		t.Fatal("expected error for empty PSK")
	}
	a1, m1, err := deriveAEAD("secret-key-alpha")
	if err != nil {
		t.Fatalf("deriveAEAD alpha: %v", err)
	}
	_, m2, err := deriveAEAD("secret-key-beta")
	if err != nil {
		t.Fatalf("deriveAEAD beta: %v", err)
	}
	if a1 == nil {
		t.Fatal("expected non-nil AEAD")
	}
	if m1 == m2 {
		t.Fatal("expected distinct magic headers for distinct PSKs")
	}
	g1 := deriveGREKey("secret-key-alpha")
	g1Again := deriveGREKey("secret-key-alpha")
	g2 := deriveGREKey("secret-key-beta")
	if g1 == 0 || g2 == 0 {
		t.Fatal("derived GRE key must never be zero")
	}
	if g1 != g1Again {
		t.Fatal("derived GRE key must be deterministic")
	}
	if g1 == g2 {
		t.Fatal("expected distinct GRE keys for distinct PSKs")
	}
	i1 := deriveICMPID("secret-key-alpha")
	i2 := deriveICMPID("secret-key-beta")
	if i1 == 0 || i2 == 0 {
		t.Fatal("derived ICMP ID must never be zero")
	}
	if i1 == i2 {
		t.Fatal("expected distinct ICMP IDs for distinct PSKs")
	}
}

func TestSealOpenAndReplayProtection(t *testing.T) {
	aead, magic, err := deriveAEAD("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	otherAEAD, otherMagic, err := deriveAEAD("fedcba9876543210fedcba9876543210")
	if err != nil {
		t.Fatal(err)
	}
	var rw replayWindow
	payload := []byte{0x11, 0xde, 0xad, 0xbe, 0xef}

	pkt1 := sealPacketWithSeq(aead, magic, 1, 1, payload)
	kind, got, ok := openPacketWithReplay(aead, magic, pkt1, &rw)
	if !ok || kind != 1 || !bytes.Equal(got, payload) {
		t.Fatalf("unexpected open result: ok=%v kind=%d got=%x", ok, kind, got)
	}
	// Exact replay must be rejected.
	if _, _, ok := openPacketWithReplay(aead, magic, pkt1, &rw); ok {
		t.Fatal("replayed packet must be rejected")
	}
	// Wrong key must be rejected.
	if _, _, ok := openPacketWithReplay(otherAEAD, otherMagic, pkt1, nil); ok {
		t.Fatal("wrong key must be rejected")
	}
	// Tampered magic/AAD must be rejected.
	badMagic := append([]byte(nil), pkt1...)
	badMagic[0] ^= 0xff
	if _, _, ok := openPacketWithReplay(aead, magic, badMagic, nil); ok {
		t.Fatal("tampered magic must be rejected")
	}
	// Tampered ciphertext must be rejected.
	badCT := append([]byte(nil), pkt1...)
	badCT[len(badCT)-1] ^= 0x01
	if _, _, ok := openPacketWithReplay(aead, magic, badCT, nil); ok {
		t.Fatal("tampered ciphertext must be rejected")
	}
	// Sequence 0 must be rejected.
	pkt0 := sealPacketWithSeq(aead, magic, 1, 0, payload)
	if _, _, ok := openPacketWithReplay(aead, magic, pkt0, &rw); ok {
		t.Fatal("seq=0 packet must be rejected")
	}
	// Jump ahead and test out-of-order within window vs too-old.
	pkt100 := sealPacketWithSeq(aead, magic, 1, 100, payload)
	if _, _, ok := openPacketWithReplay(aead, magic, pkt100, &rw); !ok {
		t.Fatal("seq=100 should be accepted")
	}
	pkt90 := sealPacketWithSeq(aead, magic, 1, 90, payload)
	if _, _, ok := openPacketWithReplay(aead, magic, pkt90, &rw); !ok {
		t.Fatal("out-of-order seq=90 within 64-pkt window should be accepted")
	}
	if _, _, ok := openPacketWithReplay(aead, magic, pkt90, &rw); ok {
		t.Fatal("duplicate seq=90 must be rejected")
	}
	pkt20 := sealPacketWithSeq(aead, magic, 1, 20, payload)
	if _, _, ok := openPacketWithReplay(aead, magic, pkt20, &rw); ok {
		t.Fatal("stale seq=20 outside 64-pkt window must be rejected")
	}
}
