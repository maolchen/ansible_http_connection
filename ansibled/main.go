package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/ansible-http/ansibled/config"
	"github.com/ansible-http/ansibled/server"
	ansibledtls "github.com/ansible-http/ansibled/tls"
	"github.com/ansible-http/ansibled/version"
)

func main() {
	// Command line flags
	var (
		configFile   string
		listen       string
		token        string
		tokenFile    string
		tlsCert      string
		tlsKey       string
		tlsClientCA  string
		skipTLS      bool
		devMode      bool
		genCert      bool
		genCertHosts stringSlice
		genCertOut   string
		genCertDays  int
		printConfig  bool
		showVersion  bool
	)

	flag.StringVar(&configFile, "config", "", "Path to configuration file")
	flag.StringVar(&listen, "listen", "", "Listen address (default: 0.0.0.0:8443)")
	flag.StringVar(&token, "token", "", "Authentication token")
	flag.StringVar(&tokenFile, "token-file", "", "Path to file containing authentication token")
	flag.StringVar(&tlsCert, "tls-cert", "", "Path to TLS certificate file")
	flag.StringVar(&tlsKey, "tls-key", "", "Path to TLS private key file")
	flag.StringVar(&tlsClientCA, "tls-client-ca", "", "Path to CA certificate for client verification (mTLS)")
	flag.BoolVar(&skipTLS, "skip-tls", false, "Skip TLS certificate verification (dev only)")
	flag.BoolVar(&devMode, "dev", false, "Development mode: auto-generate self-signed certificate")
	flag.BoolVar(&genCert, "gen-cert", false, "Generate self-signed certificate and exit")
	flag.Var(&genCertHosts, "host", "Host/IP for certificate SAN (can be specified multiple times)")
	flag.StringVar(&genCertOut, "output", "", "Output directory for generated certificate")
	flag.IntVar(&genCertDays, "days", 3650, "Certificate validity in days")
	flag.BoolVar(&printConfig, "print-config", false, "Print default configuration and exit")
	flag.BoolVar(&showVersion, "version", false, "Show version information")

	flag.Parse()

	// Handle special commands
	if showVersion {
		fmt.Printf("ansibled %s\n", version.Version)
		fmt.Printf("  commit: %s\n", version.GitCommit)
		fmt.Printf("  built:  %s\n", version.BuildDate)
		os.Exit(0)
	}

	if printConfig {
		printDefaultConfig()
		os.Exit(0)
	}

	if genCert {
		if err := generateCertificate(genCertHosts, genCertOut, genCertDays); err != nil {
			log.Fatalf("Failed to generate certificate: %v", err)
		}
		os.Exit(0)
	}

	// Load configuration
	cfg := config.DefaultConfig()

	// TODO: Load from YAML file if specified

	// Apply command line overrides
	if listen != "" {
		cfg.Server.Listen = listen
	}
	if token != "" {
		cfg.Auth.Token = token
	}
	if tokenFile != "" {
		cfg.Auth.TokenFile = tokenFile
	}
	if tlsCert != "" {
		cfg.TLS.Enabled = true
		cfg.TLS.CertFile = tlsCert
	}
	if tlsKey != "" {
		cfg.TLS.KeyFile = tlsKey
	}
	if tlsClientCA != "" {
		cfg.TLS.ClientCAFile = tlsClientCA
	}
	if devMode {
		cfg.TLS.Enabled = true
		cfg.TLS.AutoCert = true
		if len(cfg.TLS.AutoCertHosts) == 0 {
			cfg.TLS.AutoCertHosts = []string{"127.0.0.1", "localhost"}
		}
	}

	// Validate configuration
	if err := cfg.Validate(); err != nil {
		log.Fatalf("Configuration error: %v", err)
	}

	// Create and start server
	srv, err := server.New(cfg)
	if err != nil {
		log.Fatalf("Failed to create server: %v", err)
	}

	if err := srv.Start(); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}

// stringSlice is a flag.Value that accumulates multiple string values
type stringSlice []string

func (s *stringSlice) String() string {
	return fmt.Sprintf("%v", *s)
}

func (s *stringSlice) Set(value string) error {
	*s = append(*s, value)
	return nil
}

// printDefaultConfig prints the default configuration as YAML
func printDefaultConfig() {
	fmt.Println("# ansibled default configuration")
	fmt.Println("# Copy this file and modify as needed")
	fmt.Println()
	fmt.Println("server:")
	fmt.Println("  listen: \"0.0.0.0:8443\"")
	fmt.Println("  max_header_bytes: 1")
	fmt.Println("  read_timeout: 300")
	fmt.Println("  write_timeout: 300")
	fmt.Println("  max_body_bytes: 1073741824")
	fmt.Println()
	fmt.Println("tls:")
	fmt.Println("  enabled: false")
	fmt.Println("  cert_file: \"\"")
	fmt.Println("  key_file: \"\"")
	fmt.Println("  client_ca_file: \"\"")
	fmt.Println("  min_version: \"1.2\"")
	fmt.Println("  auto_cert: false")
	fmt.Println("  auto_cert_hosts:")
	fmt.Println("    - \"127.0.0.1\"")
	fmt.Println("    - \"localhost\"")
	fmt.Println()
	fmt.Println("auth:")
	fmt.Println("  token: \"\"")
	fmt.Println("  token_file: \"\"")
	fmt.Println("  tokens: []")
	fmt.Println("  hmac_enabled: false")
	fmt.Println("  hmac_key: \"\"")
	fmt.Println("  session_timeout: 3600")
	fmt.Println("  max_sessions: 100")
	fmt.Println()
	fmt.Println("executor:")
	fmt.Println("  command_filter_mode: \"blacklist\"")
	fmt.Println("  command_blacklist:")
	fmt.Println("    - \"rm -rf /\"")
	fmt.Println("    - \"mkfs\"")
	fmt.Println("    - \"dd if=\"")
	fmt.Println("  command_whitelist: []")
	fmt.Println("  command_filter_regex: []")
	fmt.Println("  default_timeout: 300")
	fmt.Println("  max_timeout: 3600")
	fmt.Println("  max_output_bytes: 10485760")
	fmt.Println("  sudo_allowed: true")
	fmt.Println("  sudo_allowed_users: []")
	fmt.Println("  default_env: {}")
	fmt.Println("  forbidden_env:")
	fmt.Println("    - \"LD_PRELOAD\"")
	fmt.Println("    - \"LD_LIBRARY_PATH\"")
	fmt.Println()
	fmt.Println("fileops:")
	fmt.Println("  upload_dir: \"/tmp/ansibled\"")
	fmt.Println("  max_file_size: 1073741824")
	fmt.Println("  chunk_size: 8388608")
	fmt.Println("  allowed_paths: []")
	fmt.Println("  forbidden_paths:")
	fmt.Println("    - \"/etc/shadow\"")
	fmt.Println("    - \"/etc/passwd\"")
	fmt.Println("    - \"/boot/\"")
	fmt.Println()
	fmt.Println("security:")
	fmt.Println("  rate_limit_enabled: true")
	fmt.Println("  rate_limit_rps: 100")
	fmt.Println("  rate_limit_burst: 200")
	fmt.Println("  ip_whitelist: []")
	fmt.Println("  audit_enabled: true")
	fmt.Println("  audit_log: \"/var/log/ansibled/audit.log\"")
	fmt.Println("  audit_format: \"json\"")
	fmt.Println("  audit_syslog: false")
	fmt.Println()
	fmt.Println("log:")
	fmt.Println("  level: \"info\"")
	fmt.Println("  format: \"json\"")
	fmt.Println("  output: \"stdout\"")
	fmt.Println("  file: \"\"")
	fmt.Println("  max_size_mb: 100")
	fmt.Println("  max_backups: 5")
}

// generateCertificate generates a self-signed certificate
func generateCertificate(hosts []string, outputDir string, days int) error {
	if len(hosts) == 0 {
		hosts = []string{"127.0.0.1", "localhost"}
	}
	if outputDir == "" {
		outputDir = "."
	}
	if days <= 0 {
		days = 3650
	}
	return ansibledtls.GenerateSelfSignedCert(hosts, outputDir, days)
}
