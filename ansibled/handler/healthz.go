package handler

import (
	"net/http"
	"os"
	"runtime"
)

// HealthzHandler handles health check requests
type HealthzHandler struct{}

// NewHealthzHandler creates a new HealthzHandler
func NewHealthzHandler() *HealthzHandler {
	return &HealthzHandler{}
}

// HandleHealthz handles GET /healthz
func (h *HealthzHandler) HandleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
	})
}

// SystemInfoHandler handles system info requests
type SystemInfoHandler struct{}

// NewSystemInfoHandler creates a new SystemInfoHandler
func NewSystemInfoHandler() *SystemInfoHandler {
	return &SystemInfoHandler{}
}

// SystemInfoResponse is the response for the system info endpoint
type SystemInfoResponse struct {
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	Hostname     string `json:"hostname"`
	AgentVersion string `json:"agent_version"`
	Pid          int    `json:"pid"`
}

// HandleSystemInfo handles GET /api/v1/system/info
func (h *SystemInfoHandler) HandleSystemInfo(w http.ResponseWriter, r *http.Request) {
	hostname, _ := os.Hostname()
	resp := SystemInfoResponse{
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Hostname:     hostname,
		AgentVersion: "1.0.0",
		Pid:          os.Getpid(),
	}
	writeJSON(w, http.StatusOK, resp)
}
