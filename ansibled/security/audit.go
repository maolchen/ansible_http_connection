package security

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditLogger logs audit events
type AuditLogger struct {
	mu       sync.Mutex
	file     *os.File
	format   string
	enabled  bool
	syslog   bool
	webhook  string
}

// AuditEntry represents a single audit log entry
type AuditEntry struct {
	Timestamp  string `json:"timestamp"`
	SessionID  string `json:"session_id"`
	Action     string `json:"action"`
	Command    string `json:"command,omitempty"`
	Path       string `json:"path,omitempty"`
	RC         int    `json:"rc,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	User       string `json:"user,omitempty"`
}

// NewAuditLogger creates a new AuditLogger
func NewAuditLogger(enabled bool, logPath, format string, syslog bool) (*AuditLogger, error) {
	if !enabled {
		return &AuditLogger{enabled: false}, nil
	}

	al := &AuditLogger{
		format:  format,
		enabled: true,
		syslog:  syslog,
	}

	// Open log file
	if logPath != "" {
		// Ensure directory exists
		dir := filepath.Dir(logPath)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, fmt.Errorf("create audit log directory: %w", err)
		}

		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return nil, fmt.Errorf("open audit log file: %w", err)
		}
		al.file = f
	}

	return al, nil
}

// LogCommand logs a command execution audit event
func (al *AuditLogger) LogCommand(sessionID, command string, rc int, remoteAddr string) {
	if !al.enabled {
		return
	}

	entry := AuditEntry{
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		SessionID:  sessionID,
		Action:     "command_exec",
		Command:    command,
		RC:         rc,
		RemoteAddr: remoteAddr,
	}

	al.write(entry)
}

// LogFileOp logs a file operation audit event
func (al *AuditLogger) LogFileOp(sessionID, action, path string, remoteAddr string) {
	if !al.enabled {
		return
	}

	entry := AuditEntry{
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		SessionID:  sessionID,
		Action:     action,
		Path:       path,
		RemoteAddr: remoteAddr,
	}

	al.write(entry)
}

// LogSession logs a session event
func (al *AuditLogger) LogSession(sessionID, action, remoteAddr string) {
	if !al.enabled {
		return
	}

	entry := AuditEntry{
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		SessionID:  sessionID,
		Action:     action,
		RemoteAddr: remoteAddr,
	}

	al.write(entry)
}

// write writes an audit entry to the log
func (al *AuditLogger) write(entry AuditEntry) {
	al.mu.Lock()
	defer al.mu.Unlock()

	var line string
	switch al.format {
	case "json":
		data, _ := json.Marshal(entry)
		line = string(data)
	default:
		line = fmt.Sprintf("[%s] %s session=%s command=%q rc=%d remote=%s",
			entry.Timestamp, entry.Action, entry.SessionID,
			entry.Command, entry.RC, entry.RemoteAddr)
	}

	if al.file != nil {
		al.file.WriteString(line + "\n")
	}

	// Syslog would be implemented here if enabled
	// For MVP, we just skip it
}

// Close closes the audit logger
func (al *AuditLogger) Close() error {
	if al.file != nil {
		return al.file.Close()
	}
	return nil
}
