package executor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// PipelineRequest is the request to execute an Ansible module via pipeline
type PipelineRequest struct {
	SessionID  string                 `json:"session_id"`
	Module     string                 `json:"module"`      // Base64-encoded module Python code
	ModuleName string                 `json:"module_name"` // Module name for logging
	Args       map[string]interface{} `json:"args"`        // Module arguments
	Stdin      string                 `json:"stdin,omitempty"`
	Timeout    int                    `json:"timeout,omitempty"`
}

// PipelineExecutor handles pipeline module execution
type PipelineExecutor struct {
	defaultTimeout int
	maxTimeout     int
	maxOutputBytes int64
	sudoAllowed    bool
	tempDir        string
}

// NewPipelineExecutor creates a new PipelineExecutor
func NewPipelineExecutor(defaultTimeout, maxTimeout int, maxOutputBytes int64, sudoAllowed bool) *PipelineExecutor {
	return &PipelineExecutor{
		defaultTimeout: defaultTimeout,
		maxTimeout:     maxTimeout,
		maxOutputBytes: maxOutputBytes,
		sudoAllowed:    sudoAllowed,
		tempDir:        "/tmp/.ansible/tmp",
	}
}

// Execute runs an Ansible module via pipeline
func (pe *PipelineExecutor) Execute(ctx context.Context, req *PipelineRequest) (*Result, error) {
	// Decode module code
	moduleCode, err := base64.StdEncoding.DecodeString(req.Module)
	if err != nil {
		return nil, fmt.Errorf("decode module: %w", err)
	}

	// Create temp directory for module
	if err := os.MkdirAll(pe.tempDir, 0755); err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}

	// Write module to temp file
	moduleFile := filepath.Join(pe.tempDir, fmt.Sprintf("ansible_module_%d.py", time.Now().UnixNano()))
	if err := os.WriteFile(moduleFile, moduleCode, 0700); err != nil {
		return nil, fmt.Errorf("write module file: %w", err)
	}
	defer os.Remove(moduleFile)

	// Prepare module arguments as JSON string for stdin
	var stdinData []byte
	if len(req.Args) > 0 {
		stdinData, err = json.Marshal(req.Args)
		if err != nil {
			return nil, fmt.Errorf("marshal args: %w", err)
		}
	} else if req.Stdin != "" {
		stdinData, err = base64.StdEncoding.DecodeString(req.Stdin)
		if err != nil {
			return nil, fmt.Errorf("decode stdin: %w", err)
		}
	}

	// Find Python interpreter
	pythonPath, err := findPython()
	if err != nil {
		return nil, fmt.Errorf("find python: %w", err)
	}

	// Build command
	cmd := exec.CommandContext(ctx, pythonPath, moduleFile)
	cmd.Env = os.Environ()

	// Set stdin
	if len(stdinData) > 0 {
		cmd.Stdin = newBytesReader(stdinData)
	}

	// Capture output
	var stdout, stderr limitedWriter
	stdout.limit = pe.maxOutputBytes
	stderr.limit = pe.maxOutputBytes
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	// Determine timeout
	timeout := pe.defaultTimeout
	if req.Timeout > 0 {
		if req.Timeout > pe.maxTimeout {
			timeout = pe.maxTimeout
		} else {
			timeout = req.Timeout
		}
	}

	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	err = cmd.Run()

	result := &Result{
		RC:     exitCode(err),
		Stdout: base64.StdEncoding.EncodeToString(stdout.Bytes()),
		Stderr: base64.StdEncoding.EncodeToString(stderr.Bytes()),
	}

	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			result.RC = 137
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

// findPython locates a Python interpreter on the system
func findPython() (string, error) {
	// Try common Python paths in order
	candidates := []string{
		"python3",
		"python",
		"/usr/bin/python3",
		"/usr/bin/python",
		"/usr/local/bin/python3",
		"/usr/local/bin/python",
	}

	for _, p := range candidates {
		path, err := exec.LookPath(p)
		if err == nil {
			return path, nil
		}
	}

	return "", fmt.Errorf("no Python interpreter found")
}

// bytesReader wraps a byte slice as an io.Reader
type bytesReader struct {
	data []byte
	pos  int
}

func newBytesReader(data []byte) *bytesReader {
	return &bytesReader{data: data}
}

func (r *bytesReader) Read(p []byte) (n int, err error) {
	if r.pos >= len(r.data) {
		return 0, fmt.Errorf("EOF")
	}
	n = copy(p, r.data[r.pos:])
	r.pos += n
	return
}
