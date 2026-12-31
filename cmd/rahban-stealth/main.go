package main

import (
	"flag"
	"log"
	"os"
	"strings"
	"time"

	"sentinel/internal/stealth"
)

func loadPSK(pskFlag, pskFile string) string {
	if strings.TrimSpace(pskFile) != "" {
		b, err := os.ReadFile(strings.TrimSpace(pskFile))
		if err != nil {
			log.Fatalf("failed to read -psk-file: %v", err)
		}
		s := strings.TrimSpace(string(b))
		for i := range b {
			b[i] = 0
		}
		return s
	}
	return strings.TrimSpace(pskFlag)
}

func main() {
	mode := flag.String("mode", "dual", "dual | server | client | bench")
	side := flag.String("side", "iran", "iran | eu (for dual mode)")
	direction := flag.String("dir", "auto", "auto | direct | reverse (for dual mode)")
	listen := flag.String("listen", "", "dual-stack listen address e.g. :24443")
	targets := flag.String("targets", "", "comma-separated peer endpoints e.g. v4:24443,[v6]:24443")
	psk := flag.String("psk", "", "shared secret key")
	pskFile := flag.String("psk-file", "", "path to 0600 file containing shared secret key")
	ipMode := flag.String("ip", "dual", "dual | v4 | v6")
	pool := flag.Int("pool", 4, "connections per reachable family per direction")
	fwd := flag.String("fwd", "", "optional localPort=targetHost:targetPort")
	holdDown := flag.Int("holddown", 10, "seconds before switching back (anti-flap)")
	benchPort := flag.Int("bench-port", 0, "optional local speedtest sink port")
	benchAddr := flag.String("addr", "127.0.0.1:18443", "local forwarded addr (bench)")
	benchMB := flag.Int64("mb", 16, "total MB per direction (bench)")
	streams := flag.Int("streams", 4, "parallel streams (bench)")
	flag.Parse()

	secret := loadPSK(*psk, *pskFile)
	switch strings.ToLower(*mode) {
	case "dual":
		if secret == "" {
			log.Fatal("-psk or -psk-file is required")
		}
		var tgts []string
		if *targets != "" {
			tgts = strings.Split(*targets, ",")
		}
		if err := stealth.RunDual(stealth.DualConfig{
			Side:       *side,
			Direction:  *direction,
			ListenAddr: *listen,
			Targets:    tgts,
			PSK:        secret,
			IPMode:     *ipMode,
			Pool:       *pool,
			FwdSpec:    *fwd,
			BenchPort:  *benchPort,
			HoldDown:   time.Duration(*holdDown) * time.Second,
		}); err != nil {
			log.Fatal(err)
		}
	case "server":
		if secret == "" {
			log.Fatal("-psk or -psk-file is required")
		}
		l := *listen
		if l == "" {
			l = ":24443"
		}
		if err := stealth.RunServer(stealth.ServerConfig{
			ListenAddr: l,
			PSK:        secret,
			BenchPort:  *benchPort,
		}); err != nil {
			log.Fatal(err)
		}
	case "client":
		if secret == "" || *targets == "" {
			log.Fatal("-psk/-psk-file and -targets are required")
		}
		f := *fwd
		if f == "" {
			f = "18443=127.0.0.1:25555"
		}
		if err := stealth.RunClient(stealth.ClientConfig{
			Targets: strings.Split(*targets, ","),
			PSK:     secret,
			Pool:    *pool,
			FwdSpec: f,
			Mode:    strings.ToLower(*ipMode),
		}); err != nil {
			log.Fatal(err)
		}
	case "bench":
		if err := stealth.RunBench(*benchAddr, (*benchMB)<<20, *streams); err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatalf("unknown mode: %s", *mode)
	}
}
