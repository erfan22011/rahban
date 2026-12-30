package config

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// CoreConfig holds runtime configuration for the Sentinel Core Engine.
// Secrets are loaded from environment variables or persisted securely with 0600 permissions in DataDir.
type CoreConfig struct {
	ListenAddr       string
	AgentListenAddr  string
	DataDir          string
	MasterKey        string
	AdminToken       string
	DevMode          bool
	EnableSim        bool
	EnableTLS        bool
	TLSCertPath      string
	TLSKeyPath       string
	EnableMTLS       bool
	MonitorNormalSec int
	MonitorFastSec   int
	RateLimitPerMin  int
	BackupRetention  int
	LeaderID         string
}

func LoadCoreConfig() CoreConfig {
	dataDir := getEnv("SENTINEL_DATA_DIR", "./data")
	_ = os.MkdirAll(dataDir, 0o700)

	devMode := getEnvBool("SENTINEL_DEV_MODE", false)
	enableSim := getEnvBool("SENTINEL_SIMULATION", false)

	masterKey := os.Getenv("SENTINEL_MASTER_KEY")
	if masterKey == "" {
		masterKey = loadOrPersistSecret(filepath.Join(dataDir, ".master.key"), 32)
	}
	adminToken := os.Getenv("SENTINEL_ADMIN_TOKEN")
	if adminToken == "" {
		adminToken = loadOrPersistSecret(filepath.Join(dataDir, ".admin.token"), 24)
	}

	host, _ := os.Hostname()
	if host == "" {
		host = "core-primary"
	}
	return CoreConfig{
		ListenAddr:       getEnv("SENTINEL_LISTEN_ADDR", "127.0.0.1:8090"),
		AgentListenAddr:  getEnv("SENTINEL_AGENT_LISTEN_ADDR", "127.0.0.1:8443"),
		DataDir:          dataDir,
		MasterKey:        masterKey,
		AdminToken:       adminToken,
		DevMode:          devMode,
		EnableSim:        enableSim,
		EnableTLS:        getEnvBool("SENTINEL_ENABLE_TLS", true),
		TLSCertPath:      os.Getenv("SENTINEL_TLS_CERT"),
		TLSKeyPath:       os.Getenv("SENTINEL_TLS_KEY"),
		EnableMTLS:       getEnvBool("SENTINEL_ENABLE_MTLS", !devMode),
		MonitorNormalSec: getEnvInt("SENTINEL_MONITOR_NORMAL_SEC", 15),
		MonitorFastSec:   getEnvInt("SENTINEL_MONITOR_FAST_SEC", 5),
		RateLimitPerMin:  getEnvInt("SENTINEL_RATE_LIMIT_PER_MIN", 1200),
		BackupRetention:  getEnvInt("SENTINEL_BACKUP_RETENTION", 20),
		LeaderID:         host,
	}
}

// AgentConfig holds runtime configuration for the lightweight Sentinel Agent.
type AgentConfig struct {
	CoreURL          string
	EnrollmentToken  string
	ServerName       string
	Role             string
	DataDir          string
	HeartbeatSec     int
	TelemetrySec     int
	MaxConcurrentCmd int
	AllowInsecureDev bool
}

func LoadAgentConfig() AgentConfig {
	return AgentConfig{
		CoreURL:          getEnv("SENTINEL_CORE_URL", "https://127.0.0.1:8443"),
		EnrollmentToken:  os.Getenv("SENTINEL_ENROLLMENT_TOKEN"),
		ServerName:       getEnv("SENTINEL_SERVER_NAME", "edge-node"),
		Role:             getEnv("SENTINEL_SERVER_ROLE", "standby"),
		DataDir:          getEnv("SENTINEL_AGENT_DATA_DIR", "./agent-data"),
		HeartbeatSec:     getEnvInt("SENTINEL_HEARTBEAT_SEC", 10),
		TelemetrySec:     getEnvInt("SENTINEL_TELEMETRY_SEC", 15),
		MaxConcurrentCmd: getEnvInt("SENTINEL_MAX_CONCURRENT_CMD", 2),
		AllowInsecureDev: getEnvBool("SENTINEL_ALLOW_INSECURE_DEV", false),
	}
}

func (c CoreConfig) NormalInterval() time.Duration {
	if c.MonitorNormalSec < 2 {
		return 15 * time.Second
	}
	return time.Duration(c.MonitorNormalSec) * time.Second
}

func (c CoreConfig) FastInterval() time.Duration {
	if c.MonitorFastSec < 1 {
		return 5 * time.Second
	}
	return time.Duration(c.MonitorFastSec) * time.Second
}

func loadOrPersistSecret(path string, numBytes int) string {
	if b, err := os.ReadFile(path); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	s := randomHex(numBytes)
	_ = os.WriteFile(path, []byte(s), 0o600)
	return s
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func getEnvInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	i, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return i
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failure: " + err.Error())
	}
	return hex.EncodeToString(b)
}
