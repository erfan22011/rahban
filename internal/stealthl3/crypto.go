package stealthl3

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
)

// dirAEAD holds independent directional AES-256-GCM ciphers so packets captured
// in one direction can never be replayed or decrypted with the opposite key.
type dirAEAD struct {
	txAEAD   cipher.AEAD
	rxAEAD   cipher.AEAD
	txPrefix byte
	rxPrefix byte
	magic    [4]byte
}

func deriveSingleAEAD(psk, label string) (cipher.AEAD, error) {
	kdf := hmac.New(sha256.New, []byte(psk))
	kdf.Write([]byte(label))
	key := kdf.Sum(nil)
	defer zeroBytes(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// deriveDirAEAD derives directional 256-bit AES-GCM ciphers (iran->eu and eu->iran)
// plus a 4-byte authenticated header magic using HMAC-SHA256 with domain separation.
func deriveDirAEAD(psk string, side string) (*dirAEAD, error) {
	if psk == "" {
		return nil, errors.New("psk is required")
	}
	i2e, err := deriveSingleAEAD(psk, "rahban-stealth-l3:i2e:v3")
	if err != nil {
		return nil, err
	}
	e2i, err := deriveSingleAEAD(psk, "rahban-stealth-l3:e2i:v3")
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte("rahban-stealth-l3:magic:v3"))
	var magic [4]byte
	copy(magic[:], mac.Sum(nil)[:4])

	if side == "eu" {
		return &dirAEAD{txAEAD: e2i, rxAEAD: i2e, txPrefix: 0x22, rxPrefix: 0x11, magic: magic}, nil
	}
	return &dirAEAD{txAEAD: i2e, rxAEAD: e2i, txPrefix: 0x11, rxPrefix: 0x22, magic: magic}, nil
}

// deriveGREKey derives a deterministic, non-zero per-PSK GRE key so no static
// wire fingerprint is exposed across deployments.
func deriveGREKey(psk string) uint32 {
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte("rahban-stealth-l3:gre-key:v3"))
	k := binary.BigEndian.Uint32(mac.Sum(nil)[:4])
	if k == 0 {
		return 1
	}
	return k
}

// deriveICMPID derives a deterministic, non-zero per-PSK ICMP identifier.
func deriveICMPID(psk string) uint16 {
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte("rahban-stealth-l3:icmp-id:v3"))
	id := binary.BigEndian.Uint16(mac.Sum(nil)[:2])
	if id == 0 {
		return 1
	}
	return id
}

func makeL3Nonce(prefix, carrierID byte, seq uint64) [12]byte {
	var n [12]byte
	n[0] = prefix
	n[1] = carrierID
	binary.BigEndian.PutUint64(n[4:12], seq)
	return n
}

// replayWindow implements a thread-safe 64-packet sliding bitmap anti-replay filter.
type replayWindow struct {
	mu          sync.Mutex
	initialized bool
	maxSeq      uint64
	bitmap      uint64
}

func (rw *replayWindow) accept(seq uint64) bool {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if seq == 0 {
		return false
	}
	if !rw.initialized {
		rw.initialized = true
		rw.maxSeq = seq
		rw.bitmap = 1
		return true
	}
	if seq > rw.maxSeq {
		shift := seq - rw.maxSeq
		if shift >= 64 {
			rw.bitmap = 1
		} else {
			rw.bitmap = (rw.bitmap << shift) | 1
		}
		rw.maxSeq = seq
		return true
	}
	diff := rw.maxSeq - seq
	if diff >= 64 {
		return false
	}
	mask := uint64(1) << diff
	if (rw.bitmap & mask) != 0 {
		return false
	}
	rw.bitmap |= mask
	return true
}

// sealPacketWithSeq encrypts [kind(1)][seq(8)][payload] using the directional
// AES-256-GCM cipher with a deterministic monotonic nonce [prefix][carrierID][0,0][seq]
// and the 4-byte HMAC-derived magic as AAD (disjoint nonce space per carrier, zero reuse).
func sealPacketWithSeq(da *dirAEAD, carrierID, kind byte, seq uint64, payload []byte) []byte {
	nonce := makeL3Nonce(da.txPrefix, carrierID, seq)
	plain := make([]byte, 9+len(payload))
	plain[0] = kind
	binary.BigEndian.PutUint64(plain[1:9], seq)
	copy(plain[9:], payload)
	ct := da.txAEAD.Seal(nil, nonce[:], plain, da.magic[:])
	out := make([]byte, 4+8+len(ct))
	copy(out[0:4], da.magic[:])
	binary.BigEndian.PutUint64(out[4:12], seq)
	copy(out[12:], ct)
	return out
}

// openPacketWithReplay verifies header magic in constant time, reconstructs the
// deterministic directional+carrier nonce, decrypts & authenticates with AES-256-GCM,
// and verifies the sequence number against the sliding anti-replay window.
func openPacketWithReplay(da *dirAEAD, carrierID byte, raw []byte, rw *replayWindow) (kind byte, payload []byte, ok bool) {
	if len(raw) < 4+8+da.rxAEAD.Overhead()+9 {
		return 0, nil, false
	}
	if !hmac.Equal(raw[0:4], da.magic[:]) {
		return 0, nil, false
	}
	seq := binary.BigEndian.Uint64(raw[4:12])
	if seq == 0 {
		return 0, nil, false
	}
	nonce := makeL3Nonce(da.rxPrefix, carrierID, seq)
	plain, err := da.rxAEAD.Open(nil, nonce[:], raw[12:], da.magic[:])
	if err != nil || len(plain) < 9 {
		return 0, nil, false
	}
	innerSeq := binary.BigEndian.Uint64(plain[1:9])
	if innerSeq != seq {
		return 0, nil, false
	}
	if rw != nil && !rw.accept(seq) {
		return 0, nil, false
	}
	return plain[0], plain[9:], true
}
