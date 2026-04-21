package handler

import (
	"encoding/json"
	"net/http"

	"github.com/ansible-http/ansibled/auth"
	"github.com/ansible-http/ansibled/executor"
)

// PipelineHandler handles pipeline execution requests
type PipelineHandler struct {
	sessionManager *auth.SessionManager
	pipelineExec   *executor.PipelineExecutor
}

// NewPipelineHandler creates a new PipelineHandler
func NewPipelineHandler(sm *auth.SessionManager, pe *executor.PipelineExecutor) *PipelineHandler {
	return &PipelineHandler{
		sessionManager: sm,
		pipelineExec:   pe,
	}
}

// HandlePipeline handles POST /api/v1/pipeline
func (ph *PipelineHandler) HandlePipeline(w http.ResponseWriter, r *http.Request) {
	// Validate session
	sessionID := r.Header.Get("X-Session-Id")
	if sessionID == "" {
		writeError(w, http.StatusUnauthorized, "missing_session", "X-Session-Id header is required")
		return
	}

	_, err := ph.sessionManager.Get(sessionID)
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
	var req executor.PipelineRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Failed to parse request body")
		return
	}
	req.SessionID = sessionID

	// Execute pipeline
	result, err := ph.pipelineExec.Execute(r.Context(), &req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}

	writeJSON(w, http.StatusOK, result)
}
