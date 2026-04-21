package config

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// Config holds the entire agent configuration
type Config struct {
	Server   ServerConfig   `yaml:"server"`
	TLS      TLSConfig      `yaml:"tls"`
	Auth     AuthConfig     `yaml:"auth"`
	Executor ExecutorConfig `yaml:"executor"`
	FileOps  FileOpsConfig  `yaml:"fileops"`
	Security SecurityConfig `yaml:"security"`
	Log      LogConfig      `yaml:"log"`
}

// ServerConfig holds HTTP server settings
type ServerConfig struct {
	Listen        string `yaml:"listen"`
	MaxHeaderMB   int    `yaml:"max_header_bytes"`
	ReadTimeout   int    `yaml:"read_timeout"`
	WriteTimeout  int    `yaml:"write_timeout"`
	MaxBodyBytes  int64  `yaml:"max_body_bytes"`
}

// TLSConfig holds TLS/HTTPS settings
type TLSConfig struct {
	Enabled       bool     `yaml:"enabled"`
	CertFile      string   `yaml:"cert_file"`
	KeyFile       string   `yaml:"key_file"`
	ClientCAFile  string   `yaml:"client_ca_file"`
	MinVersion    string   `yaml:"min_version"`
	CipherSuites  []string `yaml:"cipher_suites"`
	AutoCert      bool     `yaml:"auto_cert"`
	AutoCertHosts []string `yaml:"auto_cert_hosts"`
}

// AuthConfig holds authentication settings
type AuthConfig struct {
	Token          string   `yaml:"token"`
	TokenFile      string   `yaml:"token_file"`
	Tokens         []string `yaml:"tokens"`
	HMACEnabled    bool     `yaml:"hmac_enabled"`
	HMACKey        string   `yaml:"hmac_key"`
	SessionTimeout int      `yaml:"session_timeout"`
	MaxSessions    int      `yaml:"max_sessions"`
}

// ExecutorConfig holds command execution settings
type ExecutorConfig struct {
	CommandFilterMode  string            `yaml:"command_filter_mode"`
	CommandBlacklist   []string          `yaml:"command_blacklist"`
	CommandWhitelist   []string          `yaml:"command_whitelist"`
	CommandFilterRegex []string          `yaml:"command_filter_regex"`
	DefaultTimeout     int               `yaml:"default_timeout"`
	MaxTimeout         int               `yaml:"max_timeout"`
	MaxOutputBytes     int64             `yaml:"max_output_bytes"`
	SudoAllowed        bool              `yaml:"sudo_allowed"`
	SudoAllowedUsers   []string          `yaml:"sudo_allowed_users"`
	DefaultEnv         map[string]string `yaml:"default_env"`
	ForbiddenEnv       []string          `yaml:"forbidden_env"`
}

// FileOpsConfig holds file operation settings
type FileOpsConfig struct {
	UploadDir      string   `yaml:"upload_dir"`
	MaxFileSize    int64    `yaml:"max_file_size"`
	ChunkSize      int64    `yaml:"chunk_size"`
	AllowedPaths   []string `yaml:"allowed_paths"`
	ForbiddenPaths []string `yaml:"forbidden_paths"`
}

// SecurityConfig holds security-related settings
type SecurityConfig struct {
	RateLimitEnabled bool     `yaml:"rate_limit_enabled"`
	RateLimitRPS     int      `yaml:"rate_limit_rps"`
	RateLimitBurst   int      `yaml:"rate_limit_burst"`
	IPWhitelist      []string `yaml:"ip_whitelist"`
	AuditEnabled     bool     `yaml:"audit_enabled"`
	AuditLog         string   `yaml:"audit_log"`
	AuditFormat      string   `yaml:"audit_format"`
	AuditSyslog      bool     `yaml:"audit_syslog"`
}

// LogConfig holds logging settings
type LogConfig struct {
	Level      string `yaml:"level"`
	Format     string `yaml:"format"`
	Output     string `yaml:"output"`
	File       string `yaml:"file"`
	MaxSizeMB  int    `yaml:"max_size_mb"`
	MaxBackups int    `yaml:"max_backups"`
}

// DefaultConfig returns a Config with sensible defaults
func DefaultConfig() *Config {
	return &Config{
		Server: ServerConfig{
			Listen:       "0.0.0.0:8443",
			MaxHeaderMB:  1,
			ReadTimeout:  300,
			WriteTimeout: 300,
			MaxBodyBytes: 1073741824, // 1GB
		},
		TLS: TLSConfig{
			Enabled:    false,
			MinVersion: "1.2",
		},
		Auth: AuthConfig{
			SessionTimeout: 3600,
			MaxSessions:    100,
		},
		Executor: ExecutorConfig{
			CommandFilterMode: "blacklist",
			CommandBlacklist: []string{
				"rm -rf /",
				"mkfs",
				"dd if=",
			},
			DefaultTimeout: 300,
			MaxTimeout:     3600,
			MaxOutputBytes: 10485760, // 10MB
			SudoAllowed:    true,
			ForbiddenEnv: []string{
				"LD_PRELOAD",
				"LD_LIBRARY_PATH",
			},
		},
		FileOps: FileOpsConfig{
			UploadDir:    "/tmp/ansibled",
			MaxFileSize:  1073741824, // 1GB
			ChunkSize:    8388608,    // 8MB
			ForbiddenPaths: []string{
				"/etc/shadow",
				"/etc/passwd",
				"/boot/",
			},
		},
		Security: SecurityConfig{
			RateLimitEnabled: true,
			RateLimitRPS:     100,
			RateLimitBurst:   200,
			AuditEnabled:     true,
			AuditLog:         "/var/log/ansibled/audit.log",
			AuditFormat:      "json",
		},
		Log: LogConfig{
			Level:      "info",
			Format:     "json",
			Output:     "stdout",
			MaxSizeMB:  100,
			MaxBackups: 5,
		},
	}
}

// Validate checks the configuration for errors
func (c *Config) Validate() error {
	if c.Server.Listen == "" {
		return fmt.Errorf("server.listen is required")
	}

	// Validate listen address format
	_, _, err := net.SplitHostPort(c.Server.Listen)
	if err != nil {
		return fmt.Errorf("invalid server.listen format: %w", err)
	}

	// Validate TLS config
	if c.TLS.Enabled {
		if !c.TLS.AutoCert {
			if c.TLS.CertFile == "" {
				return fmt.Errorf("tls.cert_file is required when TLS is enabled and auto_cert is false")
			}
			if c.TLS.KeyFile == "" {
				return fmt.Errorf("tls.key_file is required when TLS is enabled and auto_cert is false")
			}
		}
	}

	// Validate auth: at least one token source
	if c.Auth.Token == "" && c.Auth.TokenFile == "" && len(c.Auth.Tokens) == 0 {
		return fmt.Errorf("at least one auth token must be configured (auth.token, auth.token_file, or auth.tokens)")
	}

	// Validate executor
	if c.Executor.CommandFilterMode != "blacklist" &&
		c.Executor.CommandFilterMode != "whitelist" &&
		c.Executor.CommandFilterMode != "none" {
		return fmt.Errorf("executor.command_filter_mode must be 'blacklist', 'whitelist', or 'none'")
	}

	if c.Executor.CommandFilterMode == "whitelist" && len(c.Executor.CommandWhitelist) == 0 {
		return fmt.Errorf("executor.command_whitelist must not be empty when filter mode is 'whitelist'")
	}

	return nil
}

// GetResolvedTokens resolves all tokens from config and token file
func (c *Config) GetResolvedTokens() ([]string, error) {
	tokens := make([]string, 0)

	// Add inline token
	if c.Auth.Token != "" {
		tokens = append(tokens, c.Auth.Token)
	}

	// Add token list
	tokens = append(tokens, c.Auth.Tokens...)

	// Load token file
	if c.Auth.TokenFile != "" {
		data, err := os.ReadFile(c.Auth.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("read token file %s: %w", c.Auth.TokenFile, err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				tokens = append(tokens, line)
			}
		}
	}

	return tokens, nil
}

// GetTLSConfig builds a crypto/tls.Config from the TLSConfig
func (c *Config) GetTLSConfig() (*tls.Config, error) {
	if !c.TLS.Enabled {
		return nil, nil
	}

	tlscfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	// Set minimum TLS version
	switch c.TLS.MinVersion {
	case "1.3":
		tlscfg.MinVersion = tls.VersionTLS13
	case "1.2":
		tlscfg.MinVersion = tls.VersionTLS12
	default:
		tlscfg.MinVersion = tls.VersionTLS12
	}

	// Load server certificate
	if c.TLS.CertFile != "" && c.TLS.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(c.TLS.CertFile, c.TLS.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load server certificate: %w", err)
		}
		tlscfg.Certificates = []tls.Certificate{cert}
	}

	// mTLS: client certificate verification
	if c.TLS.ClientCAFile != "" {
		// This will be handled in the server package
	}

	return tlscfg, nil
}

// GetListenAddr returns the listen address
func (c *Config) GetListenAddr() string {
	return c.Server.Listen
}

// GetSessionTimeout returns the session timeout duration
func (c *Config) GetSessionTimeout() time.Duration {
	return time.Duration(c.Auth.SessionTimeout) * time.Second
}
