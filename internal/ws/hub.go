package ws

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Hub broadcasts real-time JSON events to connected dashboard WebSocket clients (RFC 6455).
type Hub struct {
	mu      sync.Mutex
	clients map[net.Conn]struct{}
}

func NewHub() *Hub {
	return &Hub{clients: make(map[net.Conn]struct{})}
}

func (h *Hub) HandleWS(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "websocket upgrade required", http.StatusUpgradeRequired)
		return
	}
	// Protect against Cross-Site WebSocket Hijacking (CSWSH).
	if origin := r.Header.Get("Origin"); origin != "" {
		if !strings.HasSuffix(origin, "://"+r.Host) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	// Clear HTTP server WriteTimeout/ReadTimeout on upgraded WebSocket connection.
	_ = conn.SetDeadline(time.Time{})

	accept := computeAcceptKey(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return
	}

	h.mu.Lock()
	h.clients[conn] = struct{}{}
	h.mu.Unlock()

	go h.readLoop(conn, rw.Reader)
}

func (h *Hub) readLoop(conn net.Conn, br *bufio.Reader) {
	defer func() {
		h.mu.Lock()
		delete(h.clients, conn)
		h.mu.Unlock()
		_ = conn.Close()
	}()
	buf := make([]byte, 512)
	for {
		n, err := br.Read(buf)
		if err != nil || n == 0 {
			return
		}
		// Close frame opcode (0x8)
		if buf[0]&0x0f == 0x8 {
			return
		}
	}
}

func (h *Hub) Broadcast(eventType string, payload any) {
	msg, err := json.Marshal(map[string]any{
		"type":    eventType,
		"payload": payload,
	})
	if err != nil {
		return
	}
	frame := encodeTextFrame(msg)

	h.mu.Lock()
	defer h.mu.Unlock()
	for conn := range h.clients {
		if _, err := conn.Write(frame); err != nil {
			_ = conn.Close()
			delete(h.clients, conn)
		}
	}
}

func computeAcceptKey(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func encodeTextFrame(payload []byte) []byte {
	n := len(payload)
	var header []byte
	if n <= 125 {
		header = []byte{0x81, byte(n)}
	} else if n <= 65535 {
		header = []byte{0x81, 126, byte(n >> 8), byte(n)}
	} else {
		header = []byte{
			0x81, 127,
			byte(n >> 56), byte(n >> 48), byte(n >> 40), byte(n >> 32),
			byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n),
		}
	}
	out := make([]byte, len(header)+n)
	copy(out, header)
	copy(out[len(header):], payload)
	return out
}
