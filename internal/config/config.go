package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// MinJWTSecretLen is the shortest secret accepted for HS256 signing.
const MinJWTSecretLen = 16

// weakJWTSecrets holds placeholder values that must never sign dashboard
// tokens. Every entry is public knowledge: they ship in defaults, sample
// configs and deployment manifests, so an attacker can forge admin tokens
// whenever one of them is live. Keys must be lower-case.
var weakJWTSecrets = map[string]bool{
	"zhiyu-waf-secret-change-me": true,
	"change-me-in-production":    true,
	"change-me":                  true,
	"changeme":                   true,
	"secret":                     true,
	"password":                   true,
	"jwt-secret":                 true,
}

// IsWeakJWTSecret reports whether secret is empty, a well-known placeholder,
// or too short to be a credible HMAC key. It is exported so callers that
// mutate the secret after Validate() — notably ZHIYU_WAF_JWT_SECRET handling —
// can apply exactly the same policy.
func IsWeakJWTSecret(secret string) bool {
	trimmed := strings.TrimSpace(secret)
	if len(trimmed) < MinJWTSecretLen {
		return true
	}
	return weakJWTSecrets[strings.ToLower(trimmed)]
}

// EnsureStrongJWTSecret replaces a weak secret with a freshly generated one and
// reports whether it had to. When it returns true the previous secret is gone,
// so any session token already issued is invalidated.
func (c *Config) EnsureStrongJWTSecret() bool {
	if !IsWeakJWTSecret(c.Dashboard.JWTSecret) {
		return false
	}
	c.Dashboard.JWTSecret = GenerateRandomSecret()
	return true
}

type Config struct {
	Proxy     ProxyConfig     `yaml:"proxy"`
	Dashboard DashboardConfig `yaml:"dashboard"`
	AI        AIConfig        `yaml:"ai"`
	Engine    EngineConfig    `yaml:"engine"`
	Storage   StorageConfig   `yaml:"storage"`
	Firewall  FirewallConfig  `yaml:"firewall"`
	SSH       SSHConfig       `yaml:"ssh"`
	Alert     AlertConfig     `yaml:"alert"`
}

// FirewallConfig controls the host firewall integration. Kernel enforcement is
// optional: when nftables is unavailable the WAF keeps protecting traffic at
// the application layer and reports a degraded status.
type FirewallConfig struct {
	// ReconcileInterval is the number of seconds between kernel/local
	// reconciliations. 0 disables the periodic reconciliation.
	ReconcileInterval int `yaml:"reconcile_interval"`
}

type ProxyConfig struct {
	ListenAddr     string   `yaml:"listen_addr"`
	TLSListenAddr  string   `yaml:"tls_listen_addr"`
	BackendAddr    string   `yaml:"backend_addr"`
	TLSCertFile    string   `yaml:"tls_cert_file"`
	TLSKeyFile     string   `yaml:"tls_key_file"`
	ACMEEnabled    bool     `yaml:"acme_enabled"`
	ACMEEmail      string   `yaml:"acme_email"`
	ACMEDomains    []string `yaml:"acme_domains"`
	DynamicProtect bool     `yaml:"dynamic_protect"`
	TrustedProxies []string `yaml:"trusted_proxies"`
	ReadTimeout    int      `yaml:"read_timeout"`
	WriteTimeout   int      `yaml:"write_timeout"`
}

type DashboardConfig struct {
	ListenAddr  string   `yaml:"listen_addr"`
	JWTSecret   string   `yaml:"jwt_secret"`
	CORSOrigins []string `yaml:"cors_origins"`
	TLSCertFile string   `yaml:"tls_cert_file"`
	TLSKeyFile  string   `yaml:"tls_key_file"`
	// MetricsPublic publishes the unauthenticated Prometheus endpoint to every
	// caller that can reach listen_addr. It defaults to false: the dashboard
	// binds all interfaces by default and metrics are operational data. Enable
	// it only when a remote scraper cannot reach the host any other way.
	MetricsPublic bool `yaml:"metrics_public"`
}

type AIConfig struct {
	Enabled          bool           `yaml:"enabled"`
	Provider         string         `yaml:"provider"`
	AsyncTimeout     int            `yaml:"async_timeout"`
	CacheTTL         int            `yaml:"cache_ttl"`
	MaxRequests      int            `yaml:"max_requests_per_min"`
	FailOpen         bool           `yaml:"fail_open"`
	HighRiskPaths    []string       `yaml:"high_risk_paths"`
	PerIPRate        int            `yaml:"per_ip_rate"`
	PerIPBurst       int            `yaml:"per_ip_burst"`
	CircuitThreshold int            `yaml:"circuit_threshold"`
	CircuitReset     int            `yaml:"circuit_reset"`
	Providers        ProviderConfig `yaml:"providers"`
}

type ProviderConfig struct {
	Claude ClaudeProvider `yaml:"claude"`
	OpenAI OpenAIProvider `yaml:"openai"`
}

type ClaudeProvider struct {
	APIKey  string `yaml:"api_key"`
	Model   string `yaml:"model"`
	BaseURL string `yaml:"base_url"`
}

type OpenAIProvider struct {
	APIKey  string `yaml:"api_key"`
	Model   string `yaml:"model"`
	BaseURL string `yaml:"base_url"`
}

type EngineConfig struct {
	RulesDir        string          `yaml:"rules_dir"`
	Preset          string          `yaml:"preset"`
	ObservationMode bool            `yaml:"observation_mode"`
	RateLimit       RateLimitConfig `yaml:"rate_limit"`
}

type RateLimitConfig struct {
	RequestsPerMinute int `yaml:"requests_per_minute"`
	BurstSize         int `yaml:"burst_size"`
}

type StorageConfig struct {
	Type             string `yaml:"type"`           // "sqlite" (default) or "mysql"
	Path             string `yaml:"path"`           // SQLite db file path
	DSN              string `yaml:"dsn"`            // MySQL DSN
	MaxOpenConns     int    `yaml:"max_open_conns"` // default 25 for MySQL
	MaxIdleConns     int    `yaml:"max_idle_conns"` // default 10 for MySQL
	LogRetentionDays int    `yaml:"log_retention_days"`
}

type SSHConfig struct {
	Enabled    bool   `yaml:"enabled"`
	LogPath    string `yaml:"log_path"`
	MaxFails   int    `yaml:"max_fails"`
	BanMinutes int    `yaml:"ban_minutes"`
}

type AlertConfig struct {
	Enabled     bool        `yaml:"enabled"`
	ThrottleMin int         `yaml:"throttle_minutes"`
	WebhookURL  string      `yaml:"webhook_url"`
	Email       EmailConfig `yaml:"email"`
}

type EmailConfig struct {
	Host     string   `yaml:"host"`
	Port     int      `yaml:"port"`
	Username string   `yaml:"username"`
	Password string   `yaml:"password"`
	From     string   `yaml:"from"`
	To       []string `yaml:"to"`
}

func DefaultConfig() *Config {
	return &Config{
		Proxy: ProxyConfig{
			ListenAddr:     ":8080",
			BackendAddr:    "127.0.0.1:80",
			TrustedProxies: []string{"127.0.0.1/32", "::1/128"},
			ReadTimeout:    30,
			WriteTimeout:   30,
		},
		Dashboard: DashboardConfig{
			ListenAddr:    ":9090",
			JWTSecret:     "ZhiYu-WAF-secret-change-me",
			CORSOrigins:   []string{"http://localhost:9090"},
			MetricsPublic: false,
		},
		AI: AIConfig{
			Enabled:          false,
			Provider:         "openai",
			AsyncTimeout:     5,
			CacheTTL:         300,
			MaxRequests:      60,
			FailOpen:         true,
			PerIPRate:        10,
			PerIPBurst:       2,
			CircuitThreshold: 5,
			CircuitReset:     30,
			HighRiskPaths: []string{
				"/admin",
				"/api/admin",
				"/api/v1/admin",
				"/login",
				"/api/v1/auth/login",
				"/upload",
				"/payment",
				"/pay",
				"/checkout",
			},
			Providers: ProviderConfig{
				Claude: ClaudeProvider{
					Model:   "claude-sonnet-4-20250514",
					BaseURL: "",
				},
				OpenAI: OpenAIProvider{
					Model:   "",
					BaseURL: "",
				},
			},
		},
		Engine: EngineConfig{
			RulesDir: "./configs/rules",
			Preset:   "balanced",
			RateLimit: RateLimitConfig{
				RequestsPerMinute: 60,
				BurstSize:         10,
			},
		},
		Storage: StorageConfig{
			Type:             "sqlite",
			Path:             "./data/zhiyu-waf.db",
			LogRetentionDays: 30,
		},
		Firewall: FirewallConfig{
			ReconcileInterval: 300,
		},
		SSH: SSHConfig{
			Enabled:    false,
			MaxFails:   5,
			BanMinutes: 30,
		},
	}
}

func Load(path string) (*Config, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, fmt.Errorf("read config file: %w", err)
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config file: %w", err)
	}

	return cfg, nil
}

// Redacted returns a copy of the config with credential fields cleared, for
// writing back to disk. A config file is frequently committed to version
// control or mounted read-only, so the dashboard must never persist secrets:
// they are supplied through the file, the environment, or the database.
// The receiver is left untouched.
func (c *Config) Redacted() Config {
	out := *c
	out.Dashboard.JWTSecret = ""
	out.AI.Providers.Claude.APIKey = ""
	out.AI.Providers.OpenAI.APIKey = ""
	out.Alert.Email.Password = ""
	return out
}

// GenerateRandomSecret creates a random 32-byte hex string for JWT signing.
func GenerateRandomSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Printf("WARNING: crypto/rand.Read failed: %v, JWT secret may be predictable", err)
	}
	return hex.EncodeToString(b)
}

// Validate checks essential config fields.
func (c *Config) Validate() error {
	if c.Proxy.ListenAddr == "" {
		return fmt.Errorf("proxy.listen_addr is required")
	}
	if c.Proxy.BackendAddr == "" {
		return fmt.Errorf("proxy.backend_addr is required")
	}
	if c.Proxy.ReadTimeout <= 0 {
		c.Proxy.ReadTimeout = 30
	}
	if c.Proxy.WriteTimeout <= 0 {
		c.Proxy.WriteTimeout = 30
	}
	if c.Firewall.ReconcileInterval < 0 {
		// Negative values are invalid; treat them as "disabled" rather than
		// letting a typo turn into a hot reconcile loop.
		c.Firewall.ReconcileInterval = 0
	}
	if c.EnsureStrongJWTSecret() {
		log.Println("WARNING: dashboard.jwt_secret was empty or a well-known placeholder; generated a random secret (sessions will not persist across restarts)")
	}
	return nil
}
