package stealth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	frameData byte = 1
	frameOpen byte = 2
	frameFin  byte = 3
	framePing byte = 4
	framePong byte = 5

	maxFramePayload = 32768
	frameHdrSize    = 8 // [type:1][streamID:4][dataLen:2][padLen:1]
)

// ServerConfig configures a legacy listener-only Rahban-Stealth server.
type ServerConfig struct {
	ListenAddr string
	PSK        string
	BenchPort  int
}

// ClientConfig configures a legacy dialer-only Rahban-Stealth client.
type ClientConfig struct {
	Targets []string
	PSK     string
	Pool    int
	FwdSpec string
	Mode    string // dual | v4 | v6
}

// DualConfig configures a symmetric dual-mode (Direct + Reverse + Auto-Switch) node.
type DualConfig struct {
	Side       string   // "iran" or "eu"
	Direction  string   // "auto" | "direct" | "reverse"
	ListenAddr string   // e.g. ":24443" (optional if dialer-only)
	Targets    []string // peer endpoints e.g. ["86.54.42.78:24443", "[v6]:24443"]
	PSK        string
	IPMode     string // "dual" | "v4" | "v6"
	Pool       int    // connections per reachable family per direction
	FwdSpec    string // optional "localPort=remoteHost:remotePort"
	BenchPort  int    // optional local speedtest sink on 127.0.0.1:<port>
	HoldDown   time.Duration
}

type PathStats struct {
	Name     string
	ActiveV4 int
	ActiveV6 int
	AvgRTTMs float64
	JitterMs float64
	LossPct  float64
	Score    float64
}

func (ps PathStats) Total() int { return ps.ActiveV4 + ps.ActiveV6 }

type muxConn struct {
	conn       net.Conn
	family     string // "v4" | "v6"
	direction  string // "direct" | "reverse"
	writeMu    sync.Mutex
	mu         sync.Mutex
	streams    map[uint32]*muxStream
	nextID     uint32
	closed     atomic.Bool
	closeCh    chan struct{}
	lastPong   atomic.Int64
	rttNs      atomic.Int64
	jitterNs   atomic.Int64
	pingSent   atomic.Uint64
	pingAcked  atomic.Uint64
	writeErrs  atomic.Uint64
	allowOpen  bool
	onClosed   func(*muxConn)
}

type muxStream struct {
	id     uint32
	mc     *muxConn
	readCh chan []byte
	closed atomic.Bool
}

func newMuxConn(conn net.Conn, family, direction string, isOutbound bool, allowOpen bool) *muxConn {
	var startID uint32 = 2 // inbound uses even stream IDs
	if isOutbound {
		startID = 1 // outbound uses odd stream IDs
	}
	mc := &muxConn{
		conn:      conn,
		family:    family,
		direction: direction,
		streams:   make(map[uint32]*muxStream),
		nextID:    startID,
		closeCh:   make(chan struct{}),
		allowOpen: allowOpen,
	}
	mc.lastPong.Store(time.Now().UnixNano())
	return mc
}

func (mc *muxConn) close() {
	if mc.closed.CompareAndSwap(false, true) {
		close(mc.closeCh)
		_ = mc.conn.Close()
		mc.mu.Lock()
		for id, st := range mc.streams {
			if st.closed.CompareAndSwap(false, true) {
				close(st.readCh)
			}
			delete(mc.streams, id)
		}
		mc.mu.Unlock()
		if mc.onClosed != nil {
			mc.onClosed(mc)
		}
	}
}

func (mc *muxConn) writeFrame(fType byte, streamID uint32, payload []byte, maxPad int) error {
	if mc.closed.Load() {
		return errors.New("connection closed")
	}
	padLen := 0
	if maxPad > 0 {
		var b [1]byte
		_, _ = rand.Read(b[:])
		padLen = int(b[0]) % (maxPad + 1)
	}
	var hdr [frameHdrSize]byte
	hdr[0] = fType
	binary.BigEndian.PutUint32(hdr[1:5], streamID)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(payload)))
	hdr[7] = byte(padLen)

	buf := make([]byte, frameHdrSize+len(payload)+padLen)
	copy(buf[:frameHdrSize], hdr[:])
	copy(buf[frameHdrSize:], payload)
	if padLen > 0 {
		_, _ = rand.Read(buf[frameHdrSize+len(payload):])
	}

	mc.writeMu.Lock()
	defer mc.writeMu.Unlock()
	_ = mc.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
	_, err := mc.conn.Write(buf)
	if err != nil {
		mc.writeErrs.Add(1)
	}
	return err
}

func (mc *muxConn) readLoop() {
	defer mc.close()
	var hdr [frameHdrSize]byte
	for {
		if _, err := io.ReadFull(mc.conn, hdr[:]); err != nil {
			return
		}
		fType := hdr[0]
		sid := binary.BigEndian.Uint32(hdr[1:5])
		dLen := int(binary.BigEndian.Uint16(hdr[5:7]))
		pLen := int(hdr[7])
		if dLen > maxFramePayload {
			return
		}
		body := make([]byte, dLen+pLen)
		if dLen+pLen > 0 {
			if _, err := io.ReadFull(mc.conn, body); err != nil {
				return
			}
		}
		data := body[:dLen]
		switch fType {
		case framePing:
			_ = mc.writeFrame(framePong, sid, data, 32)
		case framePong:
			mc.lastPong.Store(time.Now().UnixNano())
			mc.pingAcked.Add(1)
			if len(data) == 8 {
				sent := int64(binary.BigEndian.Uint64(data))
				sample := time.Now().UnixNano() - sent
				if sample > 0 {
					prev := mc.rttNs.Load()
					if prev <= 0 {
						mc.rttNs.Store(sample)
					} else {
						diff := sample - prev
						if diff < 0 {
							diff = -diff
						}
						// EWMA smoothing for RTT and jitter
						mc.rttNs.Store((prev*3 + sample) / 4)
						pj := mc.jitterNs.Load()
						if pj <= 0 {
							mc.jitterNs.Store(diff)
						} else {
							mc.jitterNs.Store((pj*3 + diff) / 4)
						}
					}
				}
			}
		case frameOpen:
			if !mc.allowOpen {
				_ = mc.writeFrame(frameFin, sid, nil, 16)
				continue
			}
			target := string(data)
			st := &muxStream{id: sid, mc: mc, readCh: make(chan []byte, 256)}
			mc.mu.Lock()
			mc.streams[sid] = st
			mc.mu.Unlock()
			go mc.handleRemoteStream(st, target)
		case frameData:
			mc.mu.Lock()
			st := mc.streams[sid]
			mc.mu.Unlock()
			if st != nil && !st.closed.Load() {
				cp := make([]byte, len(data))
				copy(cp, data)
				select {
				case st.readCh <- cp:
				case <-mc.closeCh:
					return
				}
			}
		case frameFin:
			mc.mu.Lock()
			st := mc.streams[sid]
			if st != nil {
				delete(mc.streams, sid)
			}
			mc.mu.Unlock()
			if st != nil && st.closed.CompareAndSwap(false, true) {
				close(st.readCh)
			}
		}
	}
}

func (mc *muxConn) keepaliveLoop() {
	count := 0
	for {
		var wait time.Duration
		if count < 3 {
			wait = 700 * time.Millisecond
		} else {
			var jb [1]byte
			_, _ = rand.Read(jb[:])
			wait = time.Duration(3000+int(jb[0]%12)*250) * time.Millisecond
		}
		count++
		select {
		case <-mc.closeCh:
			return
		case <-time.After(wait):
			// Dead-peer detection: no pong for 18s after at least 3 pings
			last := time.Unix(0, mc.lastPong.Load())
			if count > 4 && time.Since(last) > 18*time.Second {
				mc.close()
				return
			}
			var ts [8]byte
			binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano()))
			mc.pingSent.Add(1)
			if err := mc.writeFrame(framePing, 0, ts[:], 24); err != nil {
				mc.close()
				return
			}
		}
	}
}

func (mc *muxConn) openStream(target string) (*muxStream, error) {
	sid := atomic.AddUint32(&mc.nextID, 2) // preserve odd/even parity
	st := &muxStream{id: sid, mc: mc, readCh: make(chan []byte, 256)}
	mc.mu.Lock()
	mc.streams[sid] = st
	mc.mu.Unlock()
	if err := mc.writeFrame(frameOpen, sid, []byte(target), 64); err != nil {
		mc.mu.Lock()
		delete(mc.streams, sid)
		mc.mu.Unlock()
		return nil, err
	}
	return st, nil
}

func (mc *muxConn) handleRemoteStream(st *muxStream, target string) {
	dConn, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		mc.mu.Lock()
		delete(mc.streams, st.id)
		mc.mu.Unlock()
		if st.closed.CompareAndSwap(false, true) {
			close(st.readCh)
		}
		_ = mc.writeFrame(frameFin, st.id, nil, 16)
		return
	}
	if tcp, ok := dConn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	bridgeStreamTCP(st, dConn)
}

func bridgeStreamTCP(st *muxStream, tcpConn net.Conn) {
	defer func() {
		_ = tcpConn.Close()
		if st.closed.CompareAndSwap(false, true) {
			close(st.readCh)
		}
		st.mc.mu.Lock()
		delete(st.mc.streams, st.id)
		st.mc.mu.Unlock()
		_ = st.mc.writeFrame(frameFin, st.id, nil, 16)
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, maxFramePayload)
		for {
			n, err := tcpConn.Read(buf)
			if n > 0 {
				pad := 0
				if n < 2048 {
					pad = 48
				}
				if werr := st.mc.writeFrame(frameData, st.id, buf[:n], pad); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	for chunk := range st.readCh {
		if len(chunk) > 0 {
			if _, err := tcpConn.Write(chunk); err != nil {
				break
			}
		}
	}
	_ = tcpConn.Close()
	<-done
}

func computeClientAuthTag(psk string, salt, clientPub []byte) []byte {
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte("rahban-stealth:cauth:v3:"))
	mac.Write(salt)
	mac.Write(clientPub)
	return mac.Sum(nil)
}

func computeServerAuthTag(psk string, salt, clientPub, serverPub []byte) []byte {
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte("rahban-stealth:sauth:v3:"))
	mac.Write(salt)
	mac.Write(clientPub)
	mac.Write(serverPub)
	return mac.Sum(nil)
}

func deriveDirectionalKey(psk string, shared, salt []byte, label string) []byte {
	h := hmac.New(sha256.New, []byte(psk))
	h.Write([]byte(label))
	h.Write(shared)
	h.Write(salt)
	return h.Sum(nil)
}

func makeCounterNonce(prefix byte, seq uint64) [12]byte {
	var n [12]byte
	n[0] = prefix
	binary.BigEndian.PutUint64(n[4:12], seq)
	return n
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// aeadConn wraps a raw TCP net.Conn with pure AES-256-GCM encrypted record framing,
// ephemeral X25519 Forward Secrecy (PFS), directional session keys, and strictly
// monotonic counter nonces (zero TLS ClientHello fingerprint, zero nonce reuse).
type aeadConn struct {
	net.Conn
	txAEAD    cipher.AEAD
	rxAEAD    cipher.AEAD
	txPrefix  byte
	rxPrefix  byte
	txAAD     []byte
	rxAAD     []byte
	txSeq     uint64
	rxSeq     uint64
	writeMu   sync.Mutex
	readMu    sync.Mutex
	rBuf      []byte
}

func newAEADConnPFS(c net.Conn, psk string, shared, salt []byte, isClient bool) (*aeadConn, error) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
		_ = tcp.SetReadBuffer(4 << 20)
		_ = tcp.SetWriteBuffer(4 << 20)
	}
	c2sKey := deriveDirectionalKey(psk, shared, salt, "rahban-stealth:c2s:v3:")
	s2cKey := deriveDirectionalKey(psk, shared, salt, "rahban-stealth:s2c:v3:")
	defer zeroBytes(c2sKey)
	defer zeroBytes(s2cKey)

	c2sBlk, err := aes.NewCipher(c2sKey)
	if err != nil {
		return nil, err
	}
	c2sAEAD, err := cipher.NewGCM(c2sBlk)
	if err != nil {
		return nil, err
	}
	s2cBlk, err := aes.NewCipher(s2cKey)
	if err != nil {
		return nil, err
	}
	s2cAEAD, err := cipher.NewGCM(s2cBlk)
	if err != nil {
		return nil, err
	}
	if isClient {
		return &aeadConn{
			Conn: c, txAEAD: c2sAEAD, rxAEAD: s2cAEAD,
			txPrefix: 0x01, rxPrefix: 0x02,
			txAAD: []byte("c2s:v3"), rxAAD: []byte("s2c:v3"),
		}, nil
	}
	return &aeadConn{
		Conn: c, txAEAD: s2cAEAD, rxAEAD: c2sAEAD,
		txPrefix: 0x02, rxPrefix: 0x01,
		txAAD: []byte("s2c:v3"), rxAAD: []byte("c2s:v3"),
	}, nil
}

func (a *aeadConn) Write(p []byte) (int, error) {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 32768 {
			chunk = p[:32768]
		}
		a.txSeq++
		nonce := makeCounterNonce(a.txPrefix, a.txSeq)
		ct := a.txAEAD.Seal(nil, nonce[:], chunk, a.txAAD)
		rec := make([]byte, 2+len(ct))
		binary.BigEndian.PutUint16(rec[0:2], uint16(len(ct)))
		copy(rec[2:], ct)
		if _, err := a.Conn.Write(rec); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (a *aeadConn) Read(p []byte) (int, error) {
	a.readMu.Lock()
	defer a.readMu.Unlock()
	if len(a.rBuf) > 0 {
		n := copy(p, a.rBuf)
		a.rBuf = a.rBuf[n:]
		return n, nil
	}
	var lBuf [2]byte
	if _, err := io.ReadFull(a.Conn, lBuf[:]); err != nil {
		return 0, err
	}
	rLen := int(binary.BigEndian.Uint16(lBuf[:]))
	if rLen <= a.rxAEAD.Overhead() {
		return 0, errors.New("corrupt stealth record")
	}
	rec := make([]byte, rLen)
	if _, err := io.ReadFull(a.Conn, rec); err != nil {
		return 0, err
	}
	a.rxSeq++
	nonce := makeCounterNonce(a.rxPrefix, a.rxSeq)
	plain, err := a.rxAEAD.Open(nil, nonce[:], rec, a.rxAAD)
	if err != nil {
		return 0, err
	}
	n := copy(p, plain)
	if n < len(plain) {
		a.rBuf = append(a.rBuf[:0], plain[n:]...)
	}
	return n, nil
}

// dirPool tracks active muxConns for one direction ("direct" or "reverse").
type dirPool struct {
	name  string
	mu    sync.RWMutex
	conns []*muxConn
	rr    atomic.Uint64
}

func (dp *dirPool) add(mc *muxConn) {
	dp.mu.Lock()
	dp.conns = append(dp.conns, mc)
	dp.mu.Unlock()
}

func (dp *dirPool) remove(mc *muxConn) {
	dp.mu.Lock()
	kept := dp.conns[:0]
	for _, x := range dp.conns {
		if x != mc && !x.closed.Load() {
			kept = append(kept, x)
		}
	}
	dp.conns = kept
	dp.mu.Unlock()
}

func (dp *dirPool) pick() *muxConn {
	dp.mu.RLock()
	defer dp.mu.RUnlock()
	if len(dp.conns) == 0 {
		return nil
	}
	idx := dp.rr.Add(1) % uint64(len(dp.conns))
	return dp.conns[idx]
}

func (dp *dirPool) stats() PathStats {
	dp.mu.RLock()
	defer dp.mu.RUnlock()
	ps := PathStats{Name: dp.name, Score: 1e9}
	var sumRTT, sumJit float64
	var rttN uint64
	var sent, acked, errs uint64
	for _, mc := range dp.conns {
		if mc.closed.Load() {
			continue
		}
		if mc.family == "v6" {
			ps.ActiveV6++
		} else {
			ps.ActiveV4++
		}
		if r := mc.rttNs.Load(); r > 0 {
			sumRTT += float64(r) / 1e6
			sumJit += float64(mc.jitterNs.Load()) / 1e6
			rttN++
		}
		sent += mc.pingSent.Load()
		acked += mc.pingAcked.Load()
		errs += mc.writeErrs.Load()
	}
	if ps.Total() == 0 {
		return ps
	}
	if rttN > 0 {
		ps.AvgRTTMs = sumRTT / float64(rttN)
		ps.JitterMs = sumJit / float64(rttN)
	}
	if sent >= 2 && sent > acked {
		// Allow 1 in-flight ping before counting as loss.
		missed := sent - acked
		if missed > uint64(ps.Total()) {
			missed -= uint64(ps.Total())
			ps.LossPct = float64(missed) * 100.0 / float64(sent)
			if ps.LossPct > 100 {
				ps.LossPct = 100
			}
		}
	}
	// Composite score: lower is better.
	ps.Score = ps.AvgRTTMs + ps.JitterMs*1.5 + ps.LossPct*15.0 + float64(errs)*50.0
	return ps
}

type pathArbiter struct {
	mode       string // auto | direct | reverse
	direct     *dirPool
	reverse    *dirPool
	holdDown   time.Duration
	mu         sync.Mutex
	active     string
	lastSwitch time.Time
}

func newPathArbiter(mode string, holdDown time.Duration) *pathArbiter {
	if holdDown <= 0 {
		holdDown = 10 * time.Second
	}
	return &pathArbiter{
		mode:     mode,
		direct:   &dirPool{name: "direct"},
		reverse:  &dirPool{name: "reverse"},
		holdDown: holdDown,
	}
}

func (a *pathArbiter) evaluate() (selected string, dSt, rSt PathStats) {
	dSt = a.direct.stats()
	rSt = a.reverse.stats()

	if a.mode == "direct" {
		if dSt.Total() > 0 {
			return "direct", dSt, rSt
		}
		return "", dSt, rSt
	}
	if a.mode == "reverse" {
		if rSt.Total() > 0 {
			return "reverse", dSt, rSt
		}
		return "", dSt, rSt
	}

	// auto mode: prefer healthy path with hysteresis & immediate failover on dead/severe loss.
	dOK := dSt.Total() > 0 && dSt.LossPct < 30.0
	rOK := rSt.Total() > 0 && rSt.LossPct < 30.0

	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.active
	reason := ""
	next := cur

	switch {
	case dOK && !rOK:
		next = "direct"
		reason = "reverse_unhealthy"
	case rOK && !dOK:
		next = "reverse"
		reason = "direct_unhealthy"
	case !dOK && !rOK:
		if dSt.Total() > 0 && rSt.Total() == 0 {
			next = "direct"
			reason = "only_direct_alive"
		} else if rSt.Total() > 0 && dSt.Total() == 0 {
			next = "reverse"
			reason = "only_reverse_alive"
		} else {
			next = ""
		}
	default:
		// Both healthy: apply hysteresis + hold-down to prevent flapping.
		if cur == "" {
			if dSt.Score <= rSt.Score*1.05 {
				next = "direct"
				reason = "initial_prefer_direct"
			} else {
				next = "reverse"
				reason = "initial_reverse_better"
			}
		} else if time.Since(a.lastSwitch) >= a.holdDown {
			if cur == "direct" && rSt.Score < dSt.Score*0.80 {
				next = "reverse"
				reason = "reverse_20pct_better"
			} else if cur == "reverse" && dSt.Score < rSt.Score*0.85 {
				next = "direct"
				reason = "direct_recovered_better"
			}
		}
	}

	if next != cur && next != "" {
		a.active = next
		a.lastSwitch = time.Now()
		log.Printf("arbiter switch: %s -> %s (reason=%s) | direct[v4=%d v6=%d rtt=%.1fms jit=%.1fms loss=%.1f%% score=%.1f] | reverse[v4=%d v6=%d rtt=%.1fms jit=%.1fms loss=%.1f%% score=%.1f]",
			cur, next, reason,
			dSt.ActiveV4, dSt.ActiveV6, dSt.AvgRTTMs, dSt.JitterMs, dSt.LossPct, dSt.Score,
			rSt.ActiveV4, rSt.ActiveV6, rSt.AvgRTTMs, rSt.JitterMs, rSt.LossPct, rSt.Score,
		)
	}
	return a.active, dSt, rSt
}

func (a *pathArbiter) pickConn() (*muxConn, string) {
	sel, _, _ := a.evaluate()
	switch sel {
	case "direct":
		if mc := a.direct.pick(); mc != nil {
			return mc, "direct"
		}
	case "reverse":
		if mc := a.reverse.pick(); mc != nil {
			return mc, "reverse"
		}
	}
	// Fallback if active just closed mid-select
	if a.mode == "auto" {
		if mc := a.direct.pick(); mc != nil {
			return mc, "direct"
		}
		if mc := a.reverse.pick(); mc != nil {
			return mc, "reverse"
		}
	}
	return nil, ""
}

func addrFamily(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.Contains(addr, ":") && !strings.HasPrefix(addr, "[") {
			return "v6"
		}
		return "v4"
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.To4() == nil {
		return "v6"
	}
	return "v4"
}

// RunDual runs a symmetric dual-mode (Direct + Reverse + Auto-Switch) Rahban-Stealth node.
func RunDual(cfg DualConfig) error {
	if strings.TrimSpace(cfg.PSK) == "" {
		return errors.New("psk is required")
	}
	if cfg.Pool <= 0 {
		cfg.Pool = 4
	}
	side := strings.ToLower(cfg.Side)
	if side != "eu" {
		side = "iran"
	}
	dirMode := strings.ToLower(cfg.Direction)
	if dirMode != "direct" && dirMode != "reverse" {
		dirMode = "auto"
	}
	ipMode := strings.ToLower(cfg.IPMode)
	if ipMode != "v4" && ipMode != "v6" {
		ipMode = "dual"
	}

	if cfg.BenchPort > 0 {
		go startBenchSink(fmt.Sprintf("127.0.0.1:%d", cfg.BenchPort))
	}

	arb := newPathArbiter(dirMode, cfg.HoldDown)

	// On Iran: outbound=direct, inbound=reverse.
	// On EU:   outbound=reverse, inbound=direct.
	outboundDir := "direct"
	inboundDir := "reverse"
	if side == "eu" {
		outboundDir = "reverse"
		inboundDir = "direct"
	}

	poolFor := func(d string) *dirPool {
		if d == "direct" {
			return arb.direct
		}
		return arb.reverse
	}

	// 1. Optional Listener (for accepting the opposite direction)
	if cfg.ListenAddr != "" {
		ln, err := net.Listen("tcp", cfg.ListenAddr)
		if err != nil {
			return err
		}
		log.Printf("rahban-stealth dual[%s] listening on %s (accepting=%s, mode=%s, bench=%d)", side, cfg.ListenAddr, inboundDir, dirMode, cfg.BenchPort)
		go func() {
			for {
				raw, err := ln.Accept()
				if err != nil {
					continue
				}
				go func(c net.Conn) {
					_ = c.SetDeadline(time.Now().Add(8 * time.Second))
					// Receive [salt(32)][clientPub(32)][clientAuthTag(32)]
					var reqBuf [96]byte
					if _, err := io.ReadFull(c, reqBuf[:]); err != nil {
						_ = c.Close()
						return
					}
					salt := reqBuf[0:32]
					clientPubBytes := reqBuf[32:64]
					gotTag := reqBuf[64:96]
					if !hmac.Equal(gotTag, computeClientAuthTag(cfg.PSK, salt, clientPubBytes)) {
						_ = c.Close()
						return
					}
					clientPub, err := ecdh.X25519().NewPublicKey(clientPubBytes)
					if err != nil {
						_ = c.Close()
						return
					}
					serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
					if err != nil {
						_ = c.Close()
						return
					}
					shared, err := serverPriv.ECDH(clientPub)
					if err != nil {
						_ = c.Close()
						return
					}
					serverPubBytes := serverPriv.PublicKey().Bytes()
					sTag := computeServerAuthTag(cfg.PSK, salt, clientPubBytes, serverPubBytes)
					var respBuf [64]byte
					copy(respBuf[0:32], serverPubBytes)
					copy(respBuf[32:64], sTag)
					if _, err := c.Write(respBuf[:]); err != nil {
						zeroBytes(shared)
						_ = c.Close()
						return
					}
					ac, err := newAEADConnPFS(c, cfg.PSK, shared, salt, false)
					zeroBytes(shared) // zero immediately, never retain across readLoop lifetime
					if err != nil {
						_ = c.Close()
						return
					}
					if _, err := ac.Write([]byte{0x01}); err != nil {
						_ = c.Close()
						return
					}
					// Require encrypted client-to-server key confirmation before registering in pool
					// (prevents ClientHello replay from poisoning the active connection pool).
					var confirm [1]byte
					if _, err := io.ReadFull(ac, confirm[:]); err != nil || confirm[0] != 0x02 {
						_ = c.Close()
						return
					}
					_ = c.SetDeadline(time.Time{})
					fam := addrFamily(c.RemoteAddr().String())
					dp := poolFor(inboundDir)
					mc := newMuxConn(ac, fam, inboundDir, false, true)
					mc.onClosed = dp.remove
					dp.add(mc)
					go mc.keepaliveLoop()
					mc.readLoop()
				}(raw)
			}
		}()
	}

	// 2. Optional Dialer Pool (for initiating this side's outbound direction)
	dialOne := func(addr, fam string) (*muxConn, error) {
		netType := "tcp4"
		if fam == "v6" {
			netType = "tcp6"
		}
		d := &net.Dialer{Timeout: 5 * time.Second}
		raw, err := d.Dial(netType, addr)
		if err != nil {
			return nil, err
		}
		_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
		var salt [32]byte
		if _, err := rand.Read(salt[:]); err != nil {
			_ = raw.Close()
			return nil, err
		}
		clientPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		clientPubBytes := clientPriv.PublicKey().Bytes()
		var reqBuf [96]byte
		copy(reqBuf[0:32], salt[:])
		copy(reqBuf[32:64], clientPubBytes)
		copy(reqBuf[64:96], computeClientAuthTag(cfg.PSK, salt[:], clientPubBytes))
		if _, err := raw.Write(reqBuf[:]); err != nil {
			_ = raw.Close()
			return nil, err
		}
		var respBuf [64]byte
		if _, err := io.ReadFull(raw, respBuf[:]); err != nil {
			_ = raw.Close()
			return nil, errors.New("psk auth rejected")
		}
		serverPubBytes := respBuf[0:32]
		gotServerTag := respBuf[32:64]
		if !hmac.Equal(gotServerTag, computeServerAuthTag(cfg.PSK, salt[:], clientPubBytes, serverPubBytes)) {
			_ = raw.Close()
			return nil, errors.New("server auth rejected")
		}
		serverPub, err := ecdh.X25519().NewPublicKey(serverPubBytes)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		shared, err := clientPriv.ECDH(serverPub)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		ac, err := newAEADConnPFS(raw, cfg.PSK, shared, salt[:], true)
		zeroBytes(shared)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		var ack [1]byte
		if _, err := io.ReadFull(ac, ack[:]); err != nil || ack[0] != 0x01 {
			_ = raw.Close()
			return nil, errors.New("psk auth rejected")
		}
		// Send encrypted key confirmation matching server anti-replay handshake gate.
		if _, err := ac.Write([]byte{0x02}); err != nil {
			_ = raw.Close()
			return nil, err
		}
		_ = raw.SetDeadline(time.Time{})
		dp := poolFor(outboundDir)
		mc := newMuxConn(ac, fam, outboundDir, true, true)
		mc.onClosed = dp.remove
		dp.add(mc)
		go mc.keepaliveLoop()
		go mc.readLoop()
		return mc, nil
	}

	for _, rawT := range cfg.Targets {
		t := strings.TrimSpace(rawT)
		if t == "" {
			continue
		}
		fam := addrFamily(t)
		if ipMode == "v4" && fam != "v4" {
			continue
		}
		if ipMode == "v6" && fam != "v6" {
			continue
		}
		log.Printf("rahban-stealth dual[%s] dialing %s=%s (fam=%s, pool=%d)", side, outboundDir, t, fam, cfg.Pool)
		for i := 0; i < cfg.Pool; i++ {
			go func(addr, f string) {
				for {
					mc, err := dialOne(addr, f)
					if err != nil {
						time.Sleep(3 * time.Second)
						continue
					}
					<-mc.closeCh
					time.Sleep(1 * time.Second)
				}
			}(t, fam)
		}
	}

	// 3. Periodic Arbiter Status Logger
	go func() {
		for range time.Tick(4 * time.Second) {
			sel, dSt, rSt := arb.evaluate()
			if sel == "" {
				sel = "none"
			}
			log.Printf("arbiter status: active=%s mode=%s | direct[v4=%d v6=%d rtt=%.1fms jit=%.1fms loss=%.1f%%] | reverse[v4=%d v6=%d rtt=%.1fms jit=%.1fms loss=%.1f%%]",
				sel, dirMode,
				dSt.ActiveV4, dSt.ActiveV6, dSt.AvgRTTMs, dSt.JitterMs, dSt.LossPct,
				rSt.ActiveV4, rSt.ActiveV6, rSt.AvgRTTMs, rSt.JitterMs, rSt.LossPct,
			)
		}
	}()

	// 4. Optional local TCP forwarders (comma-separated "localPort=remoteHost:remotePort") over the arbiter-selected best path
	if strings.TrimSpace(cfg.FwdSpec) != "" {
		rules := strings.Split(cfg.FwdSpec, ",")
		started := 0
		for _, rawRule := range rules {
			rule := strings.TrimSpace(rawRule)
			if rule == "" {
				continue
			}
			parts := strings.SplitN(rule, "=", 2)
			if len(parts) != 2 {
				log.Printf("rahban-stealth dual[%s] skipping invalid -fwd rule %q", side, rule)
				continue
			}
			lPort := strings.TrimSpace(parts[0])
			remoteTarget := strings.TrimSpace(parts[1])
			if lPort == "" || remoteTarget == "" {
				continue
			}
			localListen := ":" + lPort
			if strings.Contains(lPort, ":") {
				localListen = lPort
			}
			ln, err := net.Listen("tcp", localListen)
			if err != nil {
				log.Printf("rahban-stealth dual[%s] forward listen %s failed: %v", side, localListen, err)
				continue
			}
			started++
			log.Printf("rahban-stealth dual[%s] forwarding %s -> %s (mode=%s)", side, localListen, remoteTarget, dirMode)
			go func(listener net.Listener, target string) {
				for {
					c, err := listener.Accept()
					if err != nil {
						return
					}
					go func(tcpConn net.Conn) {
						if tcp, ok := tcpConn.(*net.TCPConn); ok {
							_ = tcp.SetNoDelay(true)
						}
						mc, _ := arb.pickConn()
						if mc == nil {
							_ = tcpConn.Close()
							return
						}
						st, err := mc.openStream(target)
						if err != nil {
							_ = tcpConn.Close()
							return
						}
						bridgeStreamTCP(st, tcpConn)
					}(c)
				}
			}(ln, remoteTarget)
		}
		if started == 0 {
			log.Printf("rahban-stealth dual[%s] warning: no valid -fwd listeners started from %q", side, cfg.FwdSpec)
		}
	}

	// Keep dual-mode node alive forever
	select {}
}

// RunServer keeps backward compatibility with listener-only mode.
func RunServer(cfg ServerConfig) error {
	return RunDual(DualConfig{
		Side:       "eu",
		Direction:  "direct",
		ListenAddr: cfg.ListenAddr,
		PSK:        cfg.PSK,
		BenchPort:  cfg.BenchPort,
	})
}

// RunClient keeps backward compatibility with dialer-only mode.
func RunClient(cfg ClientConfig) error {
	return RunDual(DualConfig{
		Side:      "iran",
		Direction: "direct",
		Targets:   cfg.Targets,
		PSK:       cfg.PSK,
		IPMode:    cfg.Mode,
		Pool:      cfg.Pool,
		FwdSpec:   cfg.FwdSpec,
	})
}

func startBenchSink(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("bench sink error: %v", err)
		return
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(conn net.Conn) {
			defer conn.Close()
			var hdr [9]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			mode := hdr[0]
			n := int64(binary.BigEndian.Uint64(hdr[1:9]))
			switch mode {
			case 'U':
				_, _ = io.CopyN(io.Discard, conn, n)
				_, _ = conn.Write([]byte("OK"))
			case 'D':
				buf := make([]byte, 32768)
				rem := n
				for rem > 0 {
					chunk := int64(len(buf))
					if rem < chunk {
						chunk = rem
					}
					w, err := conn.Write(buf[:chunk])
					if err != nil {
						return
					}
					rem -= int64(w)
				}
			case 'P':
				_, _ = conn.Write([]byte("P"))
			}
		}(c)
	}
}

// RunBench measures real RTT, Upload Mbps, and Download Mbps over the live tunnel.
func RunBench(addr string, totalBytes int64, streams int) error {
	if streams <= 0 {
		streams = 4
	}
	if totalBytes <= 0 {
		totalBytes = 16 << 20
	}
	var minRTT, maxRTT, sumRTT time.Duration
	for i := 0; i < 10; i++ {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			return err
		}
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		t0 := time.Now()
		var hdr [9]byte
		hdr[0] = 'P'
		_, _ = c.Write(hdr[:])
		var ack [1]byte
		if _, err := io.ReadFull(c, ack[:]); err != nil {
			_ = c.Close()
			return fmt.Errorf("rtt probe %d failed: %w", i, err)
		}
		dt := time.Since(t0)
		_ = c.Close()
		if i == 0 || dt < minRTT {
			minRTT = dt
		}
		if dt > maxRTT {
			maxRTT = dt
		}
		sumRTT += dt
	}
	avgRTT := sumRTT / 10
	fmt.Printf("RTT avg=%.2fms min=%.2fms max=%.2fms jitter=%.2fms\n",
		float64(avgRTT.Microseconds())/1000.0,
		float64(minRTT.Microseconds())/1000.0,
		float64(maxRTT.Microseconds())/1000.0,
		float64((maxRTT-minRTT).Microseconds())/1000.0,
	)

	perStream := totalBytes / int64(streams)
	tUp := time.Now()
	var wg sync.WaitGroup
	var upOK atomic.Int64
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			var hdr [9]byte
			hdr[0] = 'U'
			binary.BigEndian.PutUint64(hdr[1:9], uint64(perStream))
			if _, err := c.Write(hdr[:]); err != nil {
				return
			}
			buf := make([]byte, 32768)
			rem := perStream
			for rem > 0 {
				ch := int64(len(buf))
				if rem < ch {
					ch = rem
				}
				w, err := c.Write(buf[:ch])
				if err != nil {
					return
				}
				rem -= int64(w)
			}
			var ack [2]byte
			if _, err := io.ReadFull(c, ack[:]); err == nil {
				upOK.Add(perStream)
			}
		}()
	}
	wg.Wait()
	upDur := time.Since(tUp).Seconds()
	upMbps := (float64(upOK.Load()) * 8.0) / (upDur * 1_000_000.0)
	fmt.Printf("UPLOAD   %.2f MB in %.2fs -> %.2f Mbps (streams=%d)\n", float64(upOK.Load())/(1<<20), upDur, upMbps, streams)

	tDn := time.Now()
	var dnOK atomic.Int64
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			var hdr [9]byte
			hdr[0] = 'D'
			binary.BigEndian.PutUint64(hdr[1:9], uint64(perStream))
			if _, err := c.Write(hdr[:]); err != nil {
				return
			}
			n, _ := io.CopyN(io.Discard, c, perStream)
			dnOK.Add(n)
		}()
	}
	wg.Wait()
	dnDur := time.Since(tDn).Seconds()
	dnMbps := (float64(dnOK.Load()) * 8.0) / (dnDur * 1_000_000.0)
	fmt.Printf("DOWNLOAD %.2f MB in %.2fs -> %.2f Mbps (streams=%d)\n", float64(dnOK.Load())/(1<<20), dnDur, dnMbps, streams)
	return nil
}
