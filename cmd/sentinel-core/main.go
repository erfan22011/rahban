package main

import (
	"context"
	"crypto/tls"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"sentinel/internal/api"
	"sentinel/internal/config"
	"sentinel/internal/core"
	"sentinel/internal/tlsauto"
)

func main() {
	cfg := config.LoadCoreConfig()
	engine, err := core.NewEngine(cfg)
	if err != nil {
		log.Fatalf("failed to initialize Sentinel Core: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	engine.Start(ctx)

	staticDir := filepath.Join("web", "static")
	if _, err := os.Stat(staticDir); err != nil {
		log.Printf("warning: static dir %s not found, serving API only", staticDir)
		staticDir = ""
	}

	apiSrv := api.NewServer(engine, staticDir)
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	var agentSrv *http.Server
	if cfg.EnableMTLS {
		tlsCfg, err := engine.PKI.ServerMTLSConfig()
		if err != nil {
			log.Fatalf("failed to initialize mTLS listener: %v", err)
		}
		agentSrv = &http.Server{
			Addr:              cfg.AgentListenAddr,
			Handler:           apiSrv.AgentHandler(),
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			log.Printf("Sentinel mTLS 1.3 Agent listener active on https://%s", cfg.AgentListenAddr)
			if err := agentSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				log.Printf("mTLS listener error: %v", err)
			}
		}()
	}

	if cfg.EnableTLS {
		// Keep any persisted domain SSL certificate loaded by tlsauto.NewManager;
		// otherwise fall back to the default self-signed TLS 1.3 panel certificate.
		if !engine.TLSAuto.GetStatus().Active {
			webTLS, err := engine.PKI.ServerWebTLSConfig(cfg.TLSCertPath, cfg.TLSKeyPath)
			if err != nil {
				log.Fatalf("failed to initialize Web TLS 1.3 config: %v", err)
			}
			if len(webTLS.Certificates) > 0 {
				engine.TLSAuto.SetCertificate(webTLS.Certificates[0], tlsauto.Status{
					Domain:  "localhost",
					Mode:    "self_signed",
					Active:  true,
					Message: "گواهی پیش‌فرض TLS 1.3 فعال است. از تنظیمات می‌توانید دامنه خود را برای SSL ثبت کنید.",
				})
			}
		}
		httpServer.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS13,
			GetCertificate: engine.TLSAuto.GetCertificate,
		}
	}

	scheme := "http"
	if cfg.EnableTLS {
		scheme = "https"
	}
	go func() {
		log.Printf("Sentinel Core listening on %s://%s (dev=%v, simulation=%v, mtls=%v)",
			scheme, cfg.ListenAddr, cfg.DevMode, cfg.EnableSim, cfg.EnableMTLS)
		log.Printf("Dashboard Admin Token saved at %s", filepath.Join(cfg.DataDir, ".admin.token"))
		var err error
		if cfg.EnableTLS {
			err = httpServer.ListenAndServeTLS("", "")
		} else {
			err = httpServer.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("Web server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = httpServer.Shutdown(shutdownCtx)
	if agentSrv != nil {
		_ = agentSrv.Shutdown(shutdownCtx)
	}
	log.Println("Sentinel Core stopped gracefully.")
}
