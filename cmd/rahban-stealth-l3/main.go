//go:build linux

package main

import (
	"flag"
	"log"
	"os"
	"strings"

	"sentinel/internal/stealthl3"
)

func main() {
	side := flag.String("side", "iran", "iran | eu")
	dir := flag.String("dir", "auto", "auto | direct | reverse")
	mode := flag.String("mode", "both", "both | gre | icmp")
	tun := flag.String("tun", "rhsl3", "TUN interface name")
	cidr := flag.String("cidr", "10.240.99.1/30", "local private TUN CIDR")
	mtu := flag.Int("mtu", 1320, "TUN MTU")
	peer4 := flag.String("peer4", "", "peer public IPv4")
	peer6 := flag.String("peer6", "", "peer public IPv6 (optional)")
	psk := flag.String("psk", "", "shared secret key")
	pskFile := flag.String("psk-file", "", "path to 0600 file containing shared secret key")
	flag.Parse()

	secret := strings.TrimSpace(*psk)
	if strings.TrimSpace(*pskFile) != "" {
		b, err := os.ReadFile(strings.TrimSpace(*pskFile))
		if err != nil {
			log.Fatalf("failed to read -psk-file: %v", err)
		}
		secret = strings.TrimSpace(string(b))
		for i := range b {
			b[i] = 0
		}
	}

	if err := stealthl3.Run(stealthl3.Config{
		Side:      *side,
		Direction: *dir,
		Mode:      *mode,
		TunName:   *tun,
		LocalCIDR: *cidr,
		MTU:       *mtu,
		PeerIPv4:  *peer4,
		PeerIPv6:  *peer6,
		PSK:       secret,
	}); err != nil {
		log.Fatal(err)
	}
}
