package executor

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// Result holds the output of a command execution
type Result struct {
	RC     int    `json:"rc"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	Signal string `json:"signal,omitempty"`
}

// ExecRequest is the request to execute a command
type ExecRequest struct {
	SessionID string            `json:"session_id"`
	Command   string            `json:"command"`
	Stdin     string            `json:"stdin,omitempty"`
	Sudo      bool              `json:"sudo,omitempty"`
	SudoUser  string            `json:"sudo_user,omitempty"`
	Timeout   int               `json:"timeout,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
}

// Executor runs commands on the host system
type Executor struct {
	defaultTimeout int
	maxTimeout     int
	maxOutputBytes int64
	sudoAllowed    bool
	sudoUsers      []string
	forbiddenEnv   []string
	defaultEnv     map[string]string
}

// NewExecutor creates a new Executor with the given configuration
func NewExecutor(defaultTimeout, maxTimeout int, maxOutputBytes int64, sudoAllowed bool, sudoUsers []string, forbiddenEnv []string, defaultEnv map[string]string) *Executor {
	return &Executor{
		defaultTimeout: defaultTimeout,
		maxTimeout:     maxTimeout,
		maxOutputBytes: maxOutputBytes,
		sudoAllowed:    sudoAllowed,
		sudoUsers:      sudoUsers,
		forbiddenEnv:   forbiddenEnv,
		defaultEnv:     defaultEnv,
	}
}

// Execute runs a command and returns the result
func (e *Executor) Execute(ctx context.Context, req *ExecRequest) (*Result, error) {
	if req.Command == "" {
		return &Result{RC: 1, Stderr: "empty command"}, nil
	}

	// Build the command
	var cmd *exec.Cmd
	if req.Sudo && e.sudoAllowed {
		// Check if sudo is available
		if _, err := exec.LookPath("sudo"); err != nil {
			// sudo not available, fall back to running without sudo
			// This is common in containers and sandboxed environments
			cmd = exec.CommandContext(ctx, "sh", "-c", req.Command)
		} else {
			args := []string{}
			if req.SudoUser != "" {
				if !e.isSudoUserAllowed(req.SudoUser) {
					return &Result{RC: 1, Stderr: fmt.Sprintf("sudo user '%s' is not allowed", req.SudoUser)}, nil
				}
				args = append(args, "-u", req.SudoUser)
			}
			args = append(args, req.Command)
			cmd = exec.CommandContext(ctx, "sudo", args...)
		}
	} else {
		cmd = exec.CommandContext(ctx, "sh", "-c", req.Command)
	}

	// Set environment variables
	cmd.Env = os.Environ()
	for k, v := range e.defaultEnv {
		cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%s", k, v))
	}
	for k, v := range req.Env {
		if !isForbiddenEnv(k, e.forbiddenEnv) {
			cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%s", k, v))
		}
	}

	// Set stdin if provided
	if req.Stdin != "" {
		stdinData, err := base64.StdEncoding.DecodeString(req.Stdin)
		if err != nil {
			return nil, fmt.Errorf("decode stdin: %w", err)
		}
		cmd.Stdin = bytes.NewReader(stdinData)
	}

	// Capture output with size limits
	var stdout, stderr limitedWriter
	stdout.limit = e.maxOutputBytes
	stderr.limit = e.maxOutputBytes
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	// Determine timeout
	timeout := e.defaultTimeout
	if req.Timeout > 0 {
		if req.Timeout > e.maxTimeout {
			timeout = e.maxTimeout
		} else {
			timeout = req.Timeout
		}
	}

	// Execute with timeout
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	err := cmd.Run()

	// Build result
	result := &Result{
		RC:     exitCode(err),
		Stdout: base64.StdEncoding.EncodeToString(stdout.Bytes()),
		Stderr: base64.StdEncoding.EncodeToString(stderr.Bytes()),
	}

	// Check for signal
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			result.RC = 137 // SIGKILL exit code
			result.Signal = "SIGKILL"
		} else if exitErr, ok := err.(*exec.ExitError); ok {
			if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
				if status.Signaled() {
					result.Signal = status.Signal().String()
				}
			}
		}
	}

	return result, nil
}

// isSudoUserAllowed checks if a user is in the allowed sudo users list
func (e *Executor) isSudoUserAllowed(user string) bool {
	if len(e.sudoUsers) == 0 {
		return true // empty list means all users allowed
	}
	for _, u := range e.sudoUsers {
		if u == user {
			return true
		}
	}
	return false
}

// isForbiddenEnv checks if an env var key is in the forbidden list
func isForbiddenEnv(key string, forbidden []string) bool {
	for _, f := range forbidden {
		if strings.EqualFold(key, f) {
			return true
		}
	}
	return false
}

// exitCode extracts the exit code from an error
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			return status.ExitStatus()
		}
	}
	return 1
}

// limitedWriter is a writer that stops writing after reaching a size limit
type limitedWriter struct {
	buf   bytes.Buffer
	limit int64
	wrote int64
}

func (lw *limitedWriter) Write(p []byte) (n int, err error) {
	if lw.wrote+int64(len(p)) > lw.limit {
		allowed := lw.limit - lw.wrote
		if allowed > 0 {
			lw.buf.Write(p[:allowed])
			lw.wrote += allowed
		}
		return len(p), nil // silently truncate
	}
	n, err = lw.buf.Write(p)
	lw.wrote += int64(n)
	return
}

func (lw *limitedWriter) Bytes() []byte {
	return lw.buf.Bytes()
}
