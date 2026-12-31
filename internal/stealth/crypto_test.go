package stealth

import (
	"crypto/hmac"
	"crypto/sha256"
	"net"
	"testing"
)

func TestComputeAuthTagAndAEADRoundTrip(t *testing.T) {
	salt := []byte("1234567890123456")
	t1 := computeAuthTag("psk-one", salt)
	t2 := computeAuthTag("psk-two", salt)
	if hmac.Equal(t1, t2) {
		t.Fatal("auth tags must differ for different PSKs")
	}
	// Domain separation: auth tag sent on wire must NEVER equal derived AES-256-GCM key.
	h := hmac.New(sha256.New, []byte("psk-one"))
	h.Write([]byte("rahban-stealth:aead:v2:"))
	h.Write(salt)
	if hmac.Equal(t1, h.Sum(nil)) {
		t.Fatal("auth tag must be domain-separated from AEAD encryption key")
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	a1, err := newAEADConn(c1, "psk-one", salt)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := newAEADConn(c2, "psk-one", salt)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("rahban-stealth-encrypted-payload")
	errCh := make(chan error, 1)
	go func() {
		_, werr := a1.Write(want)
		errCh <- werr
	}()
	buf := make([]byte, 128)
	n, err := a2.Read(buf)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("write failed: %v", werr)
	}
	if string(buf[:n]) != string(want) {
		t.Fatalf("got %q, want %q", buf[:n], want)
	}
}
