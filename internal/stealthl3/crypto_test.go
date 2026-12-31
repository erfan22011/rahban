package stealthl3

import (
	"bytes"
	"testing"
)

func TestDeriveDirAEADAndKeys(t *testing.T) {
	if _, err := deriveDirAEAD("", "iran"); err == nil {
		t.Fatal("expected error for empty PSK")
	}
	ir, err := deriveDirAEAD("secret-key-alpha", "iran")
	if err != nil {
		t.Fatalf("deriveDirAEAD iran: %v", err)
	}
	eu, err := deriveDirAEAD("secret-key-alpha", "eu")
	if err != nil {
		t.Fatalf("deriveDirAEAD eu: %v", err)
	}
	other, err := deriveDirAEAD("secret-key-beta", "eu")
	if err != nil {
		t.Fatalf("deriveDirAEAD other: %v", err)
	}
	if ir.magic != eu.magic {
		t.Fatal("peers with same PSK must share magic header")
	}
	if ir.magic == other.magic {
		t.Fatal("distinct PSKs must produce distinct magic headers")
	}
	g1 := deriveGREKey("secret-key-alpha")
	g1Again := deriveGREKey("secret-key-alpha")
	g2 := deriveGREKey("secret-key-beta")
	if g1 == 0 || g2 == 0 || g1 != g1Again || g1 == g2 {
		t.Fatalf("unexpected GRE keys: g1=%x g1Again=%x g2=%x", g1, g1Again, g2)
	}
	i1 := deriveICMPID("secret-key-alpha")
	i2 := deriveICMPID("secret-key-beta")
	if i1 == 0 || i2 == 0 || i1 == i2 {
		t.Fatalf("unexpected ICMP IDs: i1=%x i2=%x", i1, i2)
	}
}

func TestDirectionalSealOpenAndReplayProtection(t *testing.T) {
	psk := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	ir, err := deriveDirAEAD(psk, "iran")
	if err != nil {
		t.Fatal(err)
	}
	eu, err := deriveDirAEAD(psk, "eu")
	if err != nil {
		t.Fatal(err)
	}
	otherEU, err := deriveDirAEAD("fedcba9876543210fedcba9876543210", "eu")
	if err != nil {
		t.Fatal(err)
	}

	var rw replayWindow
	payload := []byte{0x11, 0xde, 0xad, 0xbe, 0xef}

	pkt1 := sealPacketWithSeq(ir, 1, 1, 1, payload)
	kind, got, ok := openPacketWithReplay(eu, 1, pkt1, &rw)
	if !ok || kind != 1 || !bytes.Equal(got, payload) {
		t.Fatalf("unexpected open result: ok=%v kind=%d got=%x", ok, kind, got)
	}
	// Cross-carrier replay/injection (carrier 1 packet fed into carrier 2) MUST be rejected.
	if _, _, ok := openPacketWithReplay(eu, 2, pkt1, nil); ok {
		t.Fatal("cross-carrier packet must be rejected by disjoint carrier nonce")
	}
	// Self-reflection back to sender MUST be rejected by directional key & prefix.
	if _, _, ok := openPacketWithReplay(ir, 1, pkt1, nil); ok {
		t.Fatal("reflected packet must be rejected by directional key")
	}
	// Exact replay must be rejected.
	if _, _, ok := openPacketWithReplay(eu, 1, pkt1, &rw); ok {
		t.Fatal("replayed packet must be rejected")
	}
	// Wrong key must be rejected.
	if _, _, ok := openPacketWithReplay(otherEU, 1, pkt1, nil); ok {
		t.Fatal("wrong key must be rejected")
	}
	// Tampered magic/AAD must be rejected.
	badMagic := append([]byte(nil), pkt1...)
	badMagic[0] ^= 0xff
	if _, _, ok := openPacketWithReplay(eu, 1, badMagic, nil); ok {
		t.Fatal("tampered magic must be rejected")
	}
	// Tampered header seq must be rejected.
	badSeq := append([]byte(nil), pkt1...)
	badSeq[11] ^= 0x01
	if _, _, ok := openPacketWithReplay(eu, 1, badSeq, nil); ok {
		t.Fatal("tampered header seq must be rejected")
	}
	// Tampered ciphertext must be rejected.
	badCT := append([]byte(nil), pkt1...)
	badCT[len(badCT)-1] ^= 0x01
	if _, _, ok := openPacketWithReplay(eu, 1, badCT, nil); ok {
		t.Fatal("tampered ciphertext must be rejected")
	}
	// Sequence 0 must be rejected.
	pkt0 := sealPacketWithSeq(ir, 1, 1, 0, payload)
	if _, _, ok := openPacketWithReplay(eu, 1, pkt0, &rw); ok {
		t.Fatal("seq=0 packet must be rejected")
	}
	// Jump ahead and verify out-of-order within window vs too-old.
	pkt100 := sealPacketWithSeq(ir, 1, 1, 100, payload)
	if _, _, ok := openPacketWithReplay(eu, 1, pkt100, &rw); !ok {
		t.Fatal("seq=100 should be accepted")
	}
	pkt90 := sealPacketWithSeq(ir, 1, 1, 90, payload)
	if _, _, ok := openPacketWithReplay(eu, 1, pkt90, &rw); !ok {
		t.Fatal("out-of-order seq=90 within 64-pkt window should be accepted")
	}
	if _, _, ok := openPacketWithReplay(eu, 1, pkt90, &rw); ok {
		t.Fatal("duplicate seq=90 must be rejected")
	}
	pkt20 := sealPacketWithSeq(ir, 1, 1, 20, payload)
	if _, _, ok := openPacketWithReplay(eu, 1, pkt20, &rw); ok {
		t.Fatal("stale seq=20 outside 64-pkt window must be rejected")
	}
}
