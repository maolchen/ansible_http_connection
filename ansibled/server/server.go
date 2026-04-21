package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ansible-http/ansibled/auth"
	"github.com/ansible-http/ansibled/config"
	"github.com/ansible-http/ansibled/executor"
	"github.com/ansible-http/ansibled/handler"
	"github.com/ansible-http/ansibled/security"
	ansibledtls "github.com/ansible-http/ansibled/tls"
)

// Server is the HTTP server for ansibled
type Server struct {
	cfg            *config.Config
	tokenValidator *auth.TokenValidator
	sessionManager *auth.SessionManager
	executor       *executor.Executor
	pipelineExec   *executor.PipelineExecutor
	acl            *security.ACL
	auditLogger    *security.AuditLogger
	rateLimiter    *security.RateLimiter
	httpServer     *http.Server
}

// New creates a new Server
func New(cfg *config.Config) (*Server, error) {
	// Resolve tokens
	tokens, err := cfg.GetResolvedTokens()
	if err != nil {
		return nil, fmt.Errorf("resolve tokens: %w", err)
	}

	// Create components
	tokenValidator := auth.NewTokenValidator(tokens)
	sessionManager := auth.NewSessionManager(cfg.GetSessionTimeout(), cfg.Auth.MaxSessions)
	exec := executor.NewExecutor(
		cfg.Executor.DefaultTimeout,
		cfg.Executor.MaxTimeout,
		cfg.Executor.MaxOutputBytes,
		cfg.Executor.SudoAllowed,
		cfg.Executor.SudoAllowedUsers,
		cfg.Executor.ForbiddenEnv,
		cfg.Executor.DefaultEnv,
	)

	// Create ACL
	acl, err := security.NewACL(
		cfg.Executor.CommandFilterMode,
		cfg.Executor.CommandBlacklist,
		cfg.Executor.CommandWhitelist,
		cfg.Executor.CommandFilterRegex,
	)
	if err != nil {
		return nil, fmt.Errorf("create ACL: %w", err)
	}

	// Create audit logger
	auditLogger, err := security.NewAuditLogger(
		cfg.Security.AuditEnabled,
		cfg.Security.AuditLog,
		cfg.Security.AuditFormat,
		cfg.Security.AuditSyslog,
	)
	if err != nil {
		// Audit logger failure is not fatal, just log a warning
		log.Printf("[WARN] Failed to create audit logger: %v", err)
		auditLogger = &security.AuditLogger{}
	}

	// Create rate limiter
	rateLimiter := security.NewRateLimiter(
		cfg.Security.RateLimitEnabled,
		cfg.Security.RateLimitRPS,
		cfg.Security.RateLimitBurst,
	)

	s := &Server{
		cfg:            cfg,
		tokenValidator: tokenValidator,
		sessionManager: sessionManager,
		executor:       exec,
		pipelineExec: executor.NewPipelineExecutor(
			cfg.Executor.DefaultTimeout,
			cfg.Executor.MaxTimeout,
			cfg.Executor.MaxOutputBytes,
			cfg.Executor.SudoAllowed,
		),
		acl:         acl,
		auditLogger: auditLogger,
		rateLimiter: rateLimiter,
	}

	// Setup routes
	mux := s.setupRoutes()

	// Create HTTP server
	s.httpServer = &http.Server{
		Handler:      mux,
		ReadTimeout:  time.Duration(cfg.Server.ReadTimeout) * time.Second,
		WriteTimeout: time.Duration(cfg.Server.WriteTimeout) * time.Second,
	}

	// Setup TLS if enabled
	if cfg.TLS.Enabled {
		if cfg.TLS.AutoCert {
			hosts := cfg.TLS.AutoCertHosts
			if len(hosts) == 0 {
				hosts = []string{"127.0.0.1", "localhost"}
			}
			tlsConfig, err := ansibledtls.GenerateAutoCert(hosts)
			if err != nil {
				return nil, fmt.Errorf("auto-generate TLS cert: %w", err)
			}
			s.httpServer.TLSConfig = tlsConfig
			log.Printf("[INFO] Auto-generated self-signed TLS certificate for dev mode")
		} else {
			tlsConfig, err := ansibledtls.BuildTLSConfig(
				cfg.TLS.CertFile,
				cfg.TLS.KeyFile,
				cfg.TLS.ClientCAFile,
				cfg.TLS.MinVersion,
			)
			if err != nil {
				return nil, fmt.Errorf("setup TLS: %w", err)
			}
			s.httpServer.TLSConfig = tlsConfig
		}
	}

	return s, nil
}

// setupRoutes configures all HTTP routes
func (s *Server) setupRoutes() http.Handler {
	mux := http.NewServeMux()

	// Handlers
	healthzHandler := handler.NewHealthzHandler()
	systemHandler := handler.NewSystemInfoHandler()
	sessionHandler := handler.NewSessionHandler(s.tokenValidator, s.sessionManager)
	commandHandler := handler.NewCommandHandler(s.sessionManager, s.executor)
	pipelineHandler := handler.NewPipelineHandler(s.sessionManager, s.pipelineExec)
	fileOpsHandler := handler.NewFileOpsHandler(
		s.sessionManager,
		s.cfg.FileOps.UploadDir,
		s.cfg.FileOps.MaxFileSize,
		s.cfg.FileOps.ForbiddenPaths,
	)

	// Public endpoints (no auth required)
	mux.HandleFunc("GET /healthz", healthzHandler.HandleHealthz)

	// Token-authenticated endpoints
	mux.HandleFunc("GET /api/v1/system/info", s.requireToken(systemHandler.HandleSystemInfo))

	// Session endpoints
	mux.HandleFunc("POST /api/v1/session/connect", s.auditMiddleware("session_connect", sessionHandler.HandleConnect))
	mux.HandleFunc("POST /api/v1/session/disconnect", s.requireSession(s.auditMiddleware("session_disconnect", sessionHandler.HandleDisconnect)))
	mux.HandleFunc("GET /api/v1/session/heartbeat", s.requireSession(sessionHandler.HandleHeartbeat))

	// Command execution (session-authenticated)
	mux.HandleFunc("POST /api/v1/command/exec", s.requireSession(s.aclMiddleware(s.auditMiddleware("command_exec", commandHandler.HandleExec))))

	// Pipeline execution (session-authenticated)
	mux.HandleFunc("POST /api/v1/pipeline", s.requireSession(s.auditMiddleware("pipeline_exec", pipelineHandler.HandlePipeline)))

	// File operations (session-authenticated)
	mux.HandleFunc("POST /api/v1/file/upload", s.requireSession(s.auditMiddleware("file_upload", fileOpsHandler.HandleUpload)))
	mux.HandleFunc("GET /api/v1/file/download", s.requireSession(s.auditMiddleware("file_download", fileOpsHandler.HandleDownload)))

	// Apply global middleware
	var h http.Handler = mux
	h = s.rateLimiter.Middleware(h)
	h = s.ipWhitelistMiddleware(h)
	h = s.loggingMiddleware(h)
	h = s.recoveryMiddleware(h)

	return h
}

// Start starts the HTTP server
func (s *Server) Start() error {
	// Create listener
	listener, err := net.Listen("tcp", s.cfg.Server.Listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.cfg.Server.Listen, err)
	}

	scheme := "http"
	if s.cfg.TLS.Enabled {
		scheme = "https"
		if s.httpServer.TLSConfig != nil {
			listener = tls.NewListener(listener, s.httpServer.TLSConfig)
		}
	}

	log.Printf("[INFO] ansibled starting on %s (%s)", s.cfg.Server.Listen, scheme)
	log.Printf("[INFO] Security: ACL=%s, Audit=%v, RateLimit=%v",
		s.cfg.Executor.CommandFilterMode,
		s.cfg.Security.AuditEnabled,
		s.cfg.Security.RateLimitEnabled,
	)

	go s.setupShutdown()

	if err := s.httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("server error: %w", err)
	}

	return nil
}

// Shutdown gracefully shuts down the server
func (s *Server) Shutdown(ctx context.Context) error {
	log.Println("[INFO] ansibled shutting down...")
	if s.auditLogger != nil {
		s.auditLogger.Close()
	}
	return s.httpServer.Shutdown(ctx)
}

// setupShutdown handles OS signals for graceful shutdown
func (s *Server) setupShutdown() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	<-sigCh
	log.Println("[INFO] Received shutdown signal")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := s.Shutdown(ctx); err != nil {
		log.Printf("[ERROR] Shutdown error: %v", err)
	}
}

// requireToken is middleware that requires a valid token in the request
func (s *Server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("X-Token")
		if token == "" {
			token = r.URL.Query().Get("token")
		}
		if !s.tokenValidator.Validate(token) {
			writeServerError(w, http.StatusUnauthorized, "invalid_token", "Authentication failed")
			return
		}
		next(w, r)
	}
}

// requireSession is middleware that requires a valid session
func (s *Server) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.Header.Get("X-Session-Id")
		if sessionID == "" {
			writeServerError(w, http.StatusUnauthorized, "missing_session", "X-Session-Id header is required")
			return
		}

		_, err := s.sessionManager.Get(sessionID)
		if err != nil {
			status := http.StatusUnauthorized
			code := "session_invalid"
			if err == auth.ErrSessionExpired {
				code = "session_expired"
			}
			writeServerError(w, status, code, err.Error())
			return
		}

		next(w, r)
	}
}

// aclMiddleware checks command against ACL rules
func (s *Server) aclMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// ACL is checked inside the command handler after parsing the request body
		// This middleware is a placeholder for future request-level ACL checks
		next(w, r)
	}
}

// auditMiddleware logs audit events
func (s *Server) auditMiddleware(action string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.Header.Get("X-Session-Id")
		remoteAddr := r.RemoteAddr

		// Log the action
		if s.auditLogger != nil {
			switch action {
			case "command_exec", "pipeline_exec":
				s.auditLogger.LogCommand(sessionID, action, 0, remoteAddr)
			case "file_upload", "file_download":
				s.auditLogger.LogFileOp(sessionID, action, r.URL.Path, remoteAddr)
			default:
				s.auditLogger.LogSession(sessionID, action, remoteAddr)
			}
		}

		next(w, r)
	}
}

// ipWhitelistMiddleware checks client IP against the whitelist
func (s *Server) ipWhitelistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(s.cfg.Security.IPWhitelist) > 0 {
			clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				clientIP = r.RemoteAddr
			}

			allowed := false
			for _, cidr := range s.cfg.Security.IPWhitelist {
				_, ipNet, err := net.ParseCIDR(cidr)
				if err != nil {
					// Not a CIDR, try as plain IP
					if clientIP == cidr {
						allowed = true
						break
					}
					continue
				}
				if ipNet.Contains(net.ParseIP(clientIP)) {
					allowed = true
					break
				}
			}

			if !allowed {
				writeServerError(w, http.StatusForbidden, "forbidden", "IP address not allowed")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

// writeServerError writes an error response
func writeServerError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}
