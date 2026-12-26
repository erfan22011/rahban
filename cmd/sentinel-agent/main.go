package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"sentinel/internal/agent"
	"sentinel/internal/config"
)

func main() {
	cfg := config.LoadAgentConfig()
	a, err := agent.New(cfg)
	if err != nil {
		log.Fatalf("failed to initialize Sentinel Agent: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	log.Printf("Sentinel Agent starting (node=%s, core=%s)", cfg.ServerName, cfg.CoreURL)
	if err := a.Run(ctx); err != nil && err != context.Canceled {
		log.Fatalf("Sentinel Agent exited: %v", err)
	}
}
