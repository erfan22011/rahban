package stealth

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"net"
	"testing"
)

func TestPFSAuthDomainSeparationAndRoundTrip(t *testing.T) {
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)

	cPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cPub := cPriv.PublicKey().Bytes()
	sPub := sPriv.PublicKey().Bytes()

	cShared, err := cPriv.ECDH(sPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	sShared, err := sPriv.ECDH(cPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !hmac.Equal(cShared, sShared) {
		t.Fatal("X25519 shared secrets mismatch")
	}

	psk := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cTag := computeClientAuthTag(psk, salt, cPub)
	sTag := computeServerAuthTag(psk, salt, cPub, sPub)
	c2sKey := deriveDirectionalKey(psk, cShared, salt, "rahban-stealth:c2s:v3:")
	s2cKey := deriveDirectionalKey(psk, cShared, salt, "rahban-stealth:s2c:v3:")

	if hmac.Equal(cTag, sTag) || hmac.Equal(cTag, c2sKey) || hmac.Equal(cTag, s2cKey) || hmac.Equal(sTag, c2sKey) || hmac.Equal(sTag, s2cKey) || hmac.Equal(c2sKey, s2cKey) {
		t.Fatal("all handshake tags and directional session keys must be strictly domain-separated")
	}
	if hmac.Equal(cTag, computeClientAuthTag("wrong-psk", salt, cPub)) {
		t.Fatal("wrong PSK must produce different client auth tag")
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cli, err := newAEADConnPFS(c1, psk, cShared, salt, true)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newAEADConnPFS(c2, psk, sShared, salt, false)
	if err != nil {
		t.Fatal(err)
	}

	// Bidirectional multi-record streaming with monotonic counter nonces
	for _, msg := range []string{"hello-from-client-1", "hello-from-client-2"} {
		errCh := make(chan error, 1)
		go func(m string) {
			_, werr := cli.Write([]byte(m))
			errCh <- werr
		}(msg)
		buf := make([]byte, 128)
		n, err := srv.Read(buf)
		if err != nil {
			t.Fatalf("server read failed: %v", err)
		}
		if werr := <-errCh; werr != nil {
			t.Fatalf("client write failed: %v", werr)
		}
		if string(buf[:n]) != msg {
			t.Fatalf("got %q, want %q", buf[:n], msg)
		}
	}

	reply := "hello-from-server-1"
	errCh := make(chan error, 1)
	go func() {
		_, werr := srv.Write([]byte(reply))
		errCh <- werr
	}()
	buf := make([]byte, 128)
	n, err := cli.Read(buf)
	if err != nil {
		t.Fatalf("client read failed: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("server write failed: %v", werr)
	}
	if string(buf[:n]) != reply {
		t.Fatalf("got %q, want %q", buf[:n], reply)
	}
}
