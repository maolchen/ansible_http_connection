package handler

import (
	"encoding/json"
	"net/http"
	"os"
	"runtime"

	"github.com/ansible-http/ansibled/auth"
)

// SessionHandler handles session-related requests
type SessionHandler struct {
	tokenValidator *auth.TokenValidator
	sessionManager *auth.SessionManager
}

// NewSessionHandler creates a new SessionHandler
func NewSessionHandler(tv *auth.TokenValidator, sm *auth.SessionManager) *SessionHandler {
	return &SessionHandler{
		tokenValidator: tv,
		sessionManager: sm,
	}
}

// ConnectRequest is the request body for session connect
type ConnectRequest struct {
	Token string `json:"token"`
}

// ConnectResponse is the response body for session connect
type ConnectResponse struct {
	SessionID    string      `json:"session_id"`
	ExpiresAt    int64       `json:"expires_at"`
	AgentVersion string      `json:"agent_version"`
	SystemInfo   *SystemInfo `json:"system_info,omitempty"`
}

// SystemInfo contains basic system information
type SystemInfo struct {
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Hostname string `json:"hostname"`
}

// HandleConnect handles POST /api/v1/session/connect
func (sh *SessionHandler) HandleConnect(w http.ResponseWriter, r *http.Request) {
	var req ConnectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Failed to parse request body")
		return
	}

	// Validate token
	if !sh.tokenValidator.Validate(req.Token) {
		writeError(w, http.StatusUnauthorized, "invalid_token", "Authentication failed")
		return
	}

	// Create session
	session, err := sh.sessionManager.Create()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "max_sessions", err.Error())
		return
	}

	// Build response
	hostname, _ := os.Hostname()
	resp := ConnectResponse{
		SessionID:    session.ID,
		ExpiresAt:    session.ExpiresAt.Unix(),
		AgentVersion: "1.0.0",
		SystemInfo: &SystemInfo{
			OS:       runtime.GOOS,
			Arch:     runtime.GOARCH,
			Hostname: hostname,
		},
	}

	writeJSON(w, http.StatusOK, resp)
}

// HandleDisconnect handles POST /api/v1/session/disconnect
func (sh *SessionHandler) HandleDisconnect(w http.ResponseWriter, r *http.Request) {
	sessionID := r.Header.Get("X-Session-Id")
	if sessionID == "" {
		// Try to read from body
		var body struct {
			SessionID string `json:"session_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil && body.SessionID != "" {
			sessionID = body.SessionID
		}
	}

	if sessionID != "" {
		sh.sessionManager.Delete(sessionID)
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "disconnected"})
}

// HandleHeartbeat handles GET /api/v1/session/heartbeat
func (sh *SessionHandler) HandleHeartbeat(w http.ResponseWriter, r *http.Request) {
	sessionID := r.Header.Get("X-Session-Id")
	if sessionID == "" {
		writeError(w, http.StatusBadRequest, "missing_session", "X-Session-Id header is required")
		return
	}

	session, err := sh.sessionManager.Get(sessionID)
	if err != nil {
		status := http.StatusUnauthorized
		code := "session_invalid"
		if err == auth.ErrSessionExpired {
			code = "session_expired"
		}
		writeError(w, status, code, err.Error())
		return
	}

	// Refresh session
	if err := sh.sessionManager.Refresh(session.ID); err != nil {
		writeError(w, http.StatusUnauthorized, "session_expired", err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"session_id": session.ID,
		"expires_at": session.ExpiresAt.Unix(),
	})
}
