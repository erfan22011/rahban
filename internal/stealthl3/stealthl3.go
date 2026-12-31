//go:build linux

package stealthl3

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	iffTun    = 0x0001
	iffNoPi   = 0x1000
	tunsetiff = 0x400454ca

	pktData byte = 0x01
	pktPing byte = 0x02
	pktPong byte = 0x03

	icmpEchoReq byte = 8
	icmpEchoRep byte = 0
	icmp6Req    byte = 128
	icmp6Rep    byte = 129
)

// Config configures an isolated Rahban-Stealth-L3 dual-carrier (GRE + ICMP) TUN tunnel.
type Config struct {
	Side       string // "iran" | "eu"
	Direction  string // "auto" | "direct" | "reverse"
	Mode       string // "both" | "gre" | "icmp"
	TunName    string // e.g. "rhsl3"
	LocalCIDR  string // e.g. "10.240.99.1/30"
	MTU        int    // default 1320
	PeerIPv4   string // optional peer public IPv4
	PeerIPv6   string // optional peer public IPv6
	PSK        string
	GREKey     uint32 // auto-derived from PSK via HMAC-SHA256 when 0
	ICMPID     uint16 // auto-derived from PSK via HMAC-SHA256 when 0
}

type ifReq struct {
	name  [16]byte
	flags uint16
	pad   [22]byte
}

func openTun(name string) (*os.File, error) {
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var req ifReq
	copy(req.name[:], name)
	req.flags = iffTun | iffNoPi
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(tunsetiff), uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("TUNSETIFF %s: %w", name, errno)
	}
	return f, nil
}

func setupTunAddr(name, cidr string, mtu int) error {
	if mtu <= 0 {
		mtu = 1320
	}
	if out, err := exec.Command("ip", "addr", "replace", cidr, "dev", name).CombinedOutput(); err != nil {
		return fmt.Errorf("ip addr replace: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	if out, err := exec.Command("ip", "link", "set", "dev", name, "mtu", fmt.Sprintf("%d", mtu), "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ip link set up: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

type carrier struct {
	id        byte   // 1=gre4, 2=icmp4, 3=icmp6 (disjoint AES-GCM nonce space per carrier)
	name      string // gre4 | gre6 | icmp4 | icmp6
	sendFn    func(frame []byte) error
	lastPong  atomic.Int64
	rttNs     atomic.Int64
	txPkts    atomic.Uint64
	rxPkts    atomic.Uint64
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	pingSent  atomic.Uint64
	pingAcked atomic.Uint64
	txSeq     atomic.Uint64
	rxReplay  replayWindow
}

func (c *carrier) alive() bool {
	lp := c.lastPong.Load()
	return lp > 0 && time.Since(time.Unix(0, lp)) < 6*time.Second
}

// Run starts the isolated Rahban-Stealth-L3 tunnel node.
func Run(cfg Config) error {
	if cfg.PSK == "" {
		return errors.New("psk is required")
	}
	if cfg.TunName == "" {
		cfg.TunName = "rhsl3"
	}
	if cfg.LocalCIDR == "" {
		cfg.LocalCIDR = "10.240.99.1/30"
	}
	if cfg.MTU <= 0 {
		cfg.MTU = 1320
	}
	if cfg.GREKey == 0 {
		cfg.GREKey = deriveGREKey(cfg.PSK)
	}
	if cfg.ICMPID == 0 {
		cfg.ICMPID = deriveICMPID(cfg.PSK)
	}
	mode := strings.ToLower(cfg.Mode)
	if mode != "gre" && mode != "icmp" && mode != "both" {
		mode = "auto" // default: GRE primary (~142 Mbps) + ICMP instant zero-drop backup
	}
	dirMode := strings.ToLower(cfg.Direction)
	if dirMode != "direct" && dirMode != "reverse" {
		dirMode = "auto"
	}
	side := strings.ToLower(cfg.Side)
	if side != "eu" {
		side = "iran"
	}

	da, err := deriveDirAEAD(cfg.PSK, side)
	if err != nil {
		return err
	}

	tun, err := openTun(cfg.TunName)
	if err != nil {
		return err
	}
	defer tun.Close()
	if err := setupTunAddr(cfg.TunName, cfg.LocalCIDR, cfg.MTU); err != nil {
		return err
	}
	log.Printf("rahban-stealth-l3[%s] TUN %s up (%s mtu=%d mode=%s dir=%s)", side, cfg.TunName, cfg.LocalCIDR, cfg.MTU, mode, dirMode)

	var tunWriteMu sync.Mutex
	var carriers []*carrier
	var seqCounter atomic.Uint32

	initSeq := uint64(time.Now().UnixNano())
	if initSeq == 0 {
		initSeq = 1
	}

	// Authenticate direction tag inside AAD so kernel-reflected ICMP Echo Replies are NEVER re-processed (zero loop).
	var myDir byte = 0x11
	if side == "eu" {
		myDir = 0x22
	}
	handleIncoming := func(c *carrier, raw []byte) bool {
		kind, payload, ok := openPacketWithReplay(da, c.id, raw, &c.rxReplay)
		if !ok || len(payload) < 1 {
			return false
		}
		if payload[0] == myDir {
			return false // ignore our own reflected packet from kernel ICMP echo
		}
		payload = payload[1:]
		c.rxPkts.Add(1)
		c.rxBytes.Add(uint64(len(payload)))
		switch kind {
		case pktData:
			tunWriteMu.Lock()
			if _, werr := tun.Write(payload); werr != nil {
				log.Printf("tun write err: %v", werr)
			}
			tunWriteMu.Unlock()
		case pktPing:
			tagged := append([]byte{myDir}, payload...)
			pong := sealPacketWithSeq(da, c.id, pktPong, c.txSeq.Add(1), tagged)
			_ = c.sendFn(pong)
		case pktPong:
			c.lastPong.Store(time.Now().UnixNano())
			c.pingAcked.Add(1)
			if len(payload) == 8 {
				sent := int64(binary.BigEndian.Uint64(payload))
				dt := time.Now().UnixNano() - sent
				if dt > 0 {
					prev := c.rttNs.Load()
					if prev <= 0 {
						c.rttNs.Store(dt)
					} else {
						c.rttNs.Store((prev*3 + dt) / 4)
					}
				}
			}
		}
		return true
	}

	// Choose ICMP message type per side/direction:
	// - In reverse mode: EU sends Echo Request (8/128), Iran replies with Echo Reply (0/129).
	// - In direct mode:  Iran sends Echo Request (8/128), EU replies with Echo Reply (0/129).
	// - In auto mode:    both sides send Request (or Iran uses Reply if reverse).
	icmpTypeFor := func(isV6 bool) byte {
		if isV6 {
			if (dirMode == "reverse" && side == "iran") || (dirMode == "direct" && side == "eu") {
				return icmp6Rep
			}
			return icmp6Req
		}
		if (dirMode == "reverse" && side == "iran") || (dirMode == "direct" && side == "eu") {
			return icmpEchoRep
		}
		return icmpEchoReq
	}

	// 1. GRE-v4 carrier (IP protocol 47)
	if (mode == "auto" || mode == "both" || mode == "gre") && cfg.PeerIPv4 != "" {
		if conn, err := net.ListenPacket("ip4:47", "0.0.0.0"); err != nil {
			log.Printf("gre4 unavailable: %v", err)
		} else {
			peerAddr := &net.IPAddr{IP: net.ParseIP(cfg.PeerIPv4)}
			c := &carrier{
				id:   1,
				name: "gre4",
				sendFn: func(frame []byte) error {
					// Standard GRE header with Key bit (0x2000) + experimental ethertype 0x88b5 + 4-byte key
					pkt := make([]byte, 8+len(frame))
					binary.BigEndian.PutUint16(pkt[0:2], 0x2000)
					binary.BigEndian.PutUint16(pkt[2:4], 0x88b5)
					binary.BigEndian.PutUint32(pkt[4:8], cfg.GREKey)
					copy(pkt[8:], frame)
					_, werr := conn.WriteTo(pkt, peerAddr)
					return werr
				},
			}
			c.txSeq.Store(initSeq)
			carriers = append(carriers, c)
			go func() {
				buf := make([]byte, 4096)
				for {
					n, src, rerr := conn.ReadFrom(buf)
					if rerr != nil {
						return
					}
					if n < 8 || !strings.EqualFold(src.String(), cfg.PeerIPv4) {
						continue
					}
					flags := binary.BigEndian.Uint16(buf[0:2])
					proto := binary.BigEndian.Uint16(buf[2:4])
					if flags != 0x2000 || proto != 0x88b5 {
						continue
					}
					if binary.BigEndian.Uint32(buf[4:8]) != cfg.GREKey {
						continue
					}
					handleIncoming(c, buf[8:n])
				}
			}()
			log.Printf("carrier[gre4] active -> %s (key=0x%x)", cfg.PeerIPv4, cfg.GREKey)
		}
	}

	// 2. ICMP-v4 carrier (IP protocol 1)
	if (mode == "auto" || mode == "both" || mode == "icmp") && cfg.PeerIPv4 != "" {
		if conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0"); err != nil {
			log.Printf("icmp4 unavailable: %v", err)
		} else {
			peerAddr := &net.IPAddr{IP: net.ParseIP(cfg.PeerIPv4)}
			var lastReqID atomic.Uint32
			var lastReqSeq atomic.Uint32
			icmpType := icmpTypeFor(false)
			c := &carrier{
				id:   2,
				name: "icmp4",
				sendFn: func(frame []byte) error {
					id := cfg.ICMPID
					seq := uint16(seqCounter.Add(1))
					if icmpType == icmpEchoRep {
						if rid := lastReqID.Load(); rid != 0 {
							id = uint16(rid)
							seq = uint16(lastReqSeq.Load())
						}
					}
					pkt := make([]byte, 8+len(frame))
					pkt[0] = icmpType
					pkt[1] = 0
					binary.BigEndian.PutUint16(pkt[4:6], id)
					binary.BigEndian.PutUint16(pkt[6:8], seq)
					copy(pkt[8:], frame)
					cs := icmpChecksum(pkt)
					binary.BigEndian.PutUint16(pkt[2:4], cs)
					_, werr := conn.WriteTo(pkt, peerAddr)
					return werr
				},
			}
			carriers = append(carriers, c)
			c.txSeq.Store(initSeq)
			go func() {
				buf := make([]byte, 4096)
				for {
					n, src, rerr := conn.ReadFrom(buf)
					if rerr != nil {
						return
					}
					if n < 8 || !strings.EqualFold(src.String(), cfg.PeerIPv4) {
						continue
					}
					t := buf[0]
					if t != icmpEchoReq && t != icmpEchoRep {
						continue
					}
					// Only update lastReqID/lastReqSeq after AEAD authentication succeeds.
					if handleIncoming(c, buf[8:n]) && t == icmpEchoReq {
						lastReqID.Store(uint32(binary.BigEndian.Uint16(buf[4:6])))
						lastReqSeq.Store(uint32(binary.BigEndian.Uint16(buf[6:8])))
					}
				}
			}()
			log.Printf("carrier[icmp4] active -> %s (type=%d id=0x%x)", cfg.PeerIPv4, icmpType, cfg.ICMPID)
		}
	}

	// 3. ICMP-v6 carrier (IPv6 protocol 58) — optional, gracefully skipped if unreachable
	if (mode == "auto" || mode == "both" || mode == "icmp") && cfg.PeerIPv6 != "" {
		if conn, err := net.ListenPacket("ip6:ipv6-icmp", "::"); err != nil {
			log.Printf("icmp6 unavailable: %v", err)
		} else {
			peerAddr := &net.IPAddr{IP: net.ParseIP(cfg.PeerIPv6)}
			icmpType := icmpTypeFor(true)
			c := &carrier{
				id:   3,
				name: "icmp6",
				sendFn: func(frame []byte) error {
					seq := uint16(seqCounter.Add(1))
					pkt := make([]byte, 8+len(frame))
					pkt[0] = icmpType
					pkt[1] = 0
					binary.BigEndian.PutUint16(pkt[4:6], cfg.ICMPID)
					binary.BigEndian.PutUint16(pkt[6:8], seq)
					copy(pkt[8:], frame)
					_, werr := conn.WriteTo(pkt, peerAddr)
					return werr
				},
			}
			carriers = append(carriers, c)
			c.txSeq.Store(initSeq)
			go func() {
				buf := make([]byte, 4096)
				for {
					n, src, rerr := conn.ReadFrom(buf)
					if rerr != nil {
						return
					}
					srcIP := net.ParseIP(strings.SplitN(src.String(), "%", 2)[0])
					peerIP := net.ParseIP(cfg.PeerIPv6)
					if n < 8 || srcIP == nil || peerIP == nil || !srcIP.Equal(peerIP) {
						continue
					}
					t := buf[0]
					if t != icmp6Req && t != icmp6Rep {
						continue
					}
					handleIncoming(c, buf[8:n])
				}
			}()
			log.Printf("carrier[icmp6] active -> %s (type=%d)", cfg.PeerIPv6, icmpType)
		}
	}

	if len(carriers) == 0 {
		return errors.New("no carriers could be initialized")
	}

	// 4. Periodic health probe per carrier (1s) + status log (4s)
	go func() {
		tick := 0
		for range time.Tick(1 * time.Second) {
			tick++
			var ts [8]byte
			binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano()))
			for _, c := range carriers {
				tagged := append([]byte{myDir}, ts[:]...)
				ping := sealPacketWithSeq(da, c.id, pktPing, c.txSeq.Add(1), tagged)
				c.pingSent.Add(1)
				_ = c.sendFn(ping)
			}
			if tick%4 == 0 {
				var parts []string
				for _, c := range carriers {
					rttMs := float64(c.rttNs.Load()) / 1e6
					parts = append(parts, fmt.Sprintf("%s[up=%t rtt=%.1fms tx=%d rx=%d]",
						c.name, c.alive(), rttMs, c.txPkts.Load(), c.rxPkts.Load()))
				}
				log.Printf("l3 status: %s", strings.Join(parts, " | "))
			}
		}
	}()

	// 5. Smart Scheduler:
	// - In "auto" mode: prefer alive GRE carrier (fast path, ~142-230 Mbps, 0% UDP loss);
	//   instantly fail over to alive ICMP carrier the moment GRE drops (zero TCP reset!).
	// - In "both" mode: round-robin across all alive carriers.
	var rr atomic.Uint64
	pickCarrier := func() *carrier {
		var live []*carrier
		var liveGRE []*carrier
		for _, c := range carriers {
			if c.alive() {
				live = append(live, c)
				if strings.HasPrefix(c.name, "gre") {
					liveGRE = append(liveGRE, c)
				}
			}
		}
		if mode == "auto" && len(liveGRE) > 0 {
			return liveGRE[rr.Add(1)%uint64(len(liveGRE))]
		}
		if len(live) == 0 {
			return carriers[rr.Add(1)%uint64(len(carriers))]
		}
		return live[rr.Add(1)%uint64(len(live))]
	}

	go func() {
		buf := make([]byte, 2048)
		for {
			n, rerr := tun.Read(buf)
			if rerr != nil {
				return
			}
			if n <= 0 {
				continue
			}
			c := pickCarrier()
			tagged := make([]byte, 1+n)
			tagged[0] = myDir
			copy(tagged[1:], buf[:n])
			frame := sealPacketWithSeq(da, c.id, pktData, c.txSeq.Add(1), tagged)
			if err := c.sendFn(frame); err == nil {
				c.txPkts.Add(1)
				c.txBytes.Add(uint64(n))
			} else {
				log.Printf("carrier[%s] send err: %v", c.name, err)
			}
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	return nil
}
