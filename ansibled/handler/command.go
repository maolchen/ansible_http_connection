package handler

import (
	"encoding/json"
	"net/http"

	"github.com/ansible-http/ansibled/auth"
	"github.com/ansible-http/ansibled/executor"
)

// CommandHandler handles command execution requests
type CommandHandler struct {
	sessionManager *auth.SessionManager
	executor       *executor.Executor
}

// NewCommandHandler creates a new CommandHandler
func NewCommandHandler(sm *auth.SessionManager, exec *executor.Executor) *CommandHandler {
	return &CommandHandler{
		sessionManager: sm,
		executor:       exec,
	}
}

// HandleExec handles POST /api/v1/command/exec
func (ch *CommandHandler) HandleExec(w http.ResponseWriter, r *http.Request) {
	// Validate session
	sessionID := r.Header.Get("X-Session-Id")
	if sessionID == "" {
		writeError(w, http.StatusUnauthorized, "missing_session", "X-Session-Id header is required")
		return
	}

	_, err := ch.sessionManager.Get(sessionID)
	if err != nil {
		status := http.StatusUnauthorized
		code := "session_invalid"
		if err == auth.ErrSessionExpired {
			code = "session_expired"
		}
		writeError(w, status, code, err.Error())
		return
	}

	// Parse request
	var req executor.ExecRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Failed to parse request body")
		return
	}
	req.SessionID = sessionID

	// Execute command
	result, err := ch.executor.Execute(r.Context(), &req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}

	writeJSON(w, http.StatusOK, result)
}
