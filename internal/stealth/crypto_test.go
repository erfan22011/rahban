package stealth

import (
	"crypto/hmac"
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
