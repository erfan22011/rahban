package stealthl3

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
)

// deriveAEAD derives a 256-bit AES-GCM cipher and 4-byte authenticated header magic
// from the pre-shared key using HMAC-SHA256 with domain separation.
func deriveAEAD(psk string) (cipher.AEAD, [4]byte, error) {
	if psk == "" {
		return nil, [4]byte{}, errors.New("psk is required")
	}
	kdf := hmac.New(sha256.New, []byte(psk))
	kdf.Write([]byte("rahban-stealth-l3:aead:v2"))
	key := kdf.Sum(nil)

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, [4]byte{}, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, [4]byte{}, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("magic:v2"))
	sum := mac.Sum(nil)
	var magic [4]byte
	copy(magic[:], sum[:4])
	return aead, magic, nil
}

// deriveGREKey derives a deterministic, non-zero per-PSK GRE key so no static
// wire fingerprint (like 0x52483333) is exposed across deployments.
func deriveGREKey(psk string) uint32 {
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte("rahban-stealth-l3:gre-key:v2"))
	k := binary.BigEndian.Uint32(mac.Sum(nil)[:4])
	if k == 0 {
		return 1
	}
	return k
}

// deriveICMPID derives a deterministic, non-zero per-PSK ICMP identifier.
func deriveICMPID(psk string) uint16 {
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte("rahban-stealth-l3:icmp-id:v2"))
	id := binary.BigEndian.Uint16(mac.Sum(nil)[:2])
	if id == 0 {
		return 1
	}
	return id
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

// sealPacketWithSeq encrypts [kind(1)][seq(8)][payload] using AES-256-GCM with a fresh
// random nonce and the 4-byte HMAC-derived magic as AAD.
func sealPacketWithSeq(aead cipher.AEAD, magic [4]byte, kind byte, seq uint64, payload []byte) []byte {
	ns := aead.NonceSize()
	nonce := make([]byte, ns)
	_, _ = rand.Read(nonce)
	plain := make([]byte, 9+len(payload))
	plain[0] = kind
	binary.BigEndian.PutUint64(plain[1:9], seq)
	copy(plain[9:], payload)
	ct := aead.Seal(nil, nonce, plain, magic[:])
	out := make([]byte, 4+ns+len(ct))
	copy(out[0:4], magic[:])
	copy(out[4:4+ns], nonce)
	copy(out[4+ns:], ct)
	return out
}

// openPacketWithReplay verifies the header magic in constant time, decrypts and
// authenticates the payload with AES-256-GCM, and checks the sliding anti-replay window.
func openPacketWithReplay(aead cipher.AEAD, magic [4]byte, raw []byte, rw *replayWindow) (kind byte, payload []byte, ok bool) {
	ns := aead.NonceSize()
	if len(raw) < 4+ns+aead.Overhead()+9 {
		return 0, nil, false
	}
	if !hmac.Equal(raw[0:4], magic[:]) {
		return 0, nil, false
	}
	plain, err := aead.Open(nil, raw[4:4+ns], raw[4+ns:], magic[:])
	if err != nil || len(plain) < 9 {
		return 0, nil, false
	}
	seq := binary.BigEndian.Uint64(plain[1:9])
	if rw != nil && !rw.accept(seq) {
		return 0, nil, false
	}
	return plain[0], plain[9:], true
}
