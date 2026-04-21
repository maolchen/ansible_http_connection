package handler

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/ansible-http/ansibled/auth"
)

// FileOpsHandler handles file upload and download requests
type FileOpsHandler struct {
	sessionManager *auth.SessionManager
	uploadDir      string
	maxFileSize    int64
	forbiddenPaths []string
}

// NewFileOpsHandler creates a new FileOpsHandler
func NewFileOpsHandler(sm *auth.SessionManager, uploadDir string, maxFileSize int64, forbiddenPaths []string) *FileOpsHandler {
	return &FileOpsHandler{
		sessionManager: sm,
		uploadDir:      uploadDir,
		maxFileSize:    maxFileSize,
		forbiddenPaths: forbiddenPaths,
	}
}

// UploadResponse is the response for file upload
type UploadResponse struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	Checksum string `json:"checksum"`
	Mode     string `json:"mode,omitempty"`
}

// HandleUpload handles POST /api/v1/file/upload
func (fh *FileOpsHandler) HandleUpload(w http.ResponseWriter, r *http.Request) {
	// Validate session
	sessionID := r.Header.Get("X-Session-Id")
	if sessionID == "" {
		writeError(w, http.StatusUnauthorized, "missing_session", "X-Session-Id header is required")
		return
	}

	_, err := fh.sessionManager.Get(sessionID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "session_invalid", err.Error())
		return
	}

	// Parse multipart form (max file size)
	if err := r.ParseMultipartForm(fh.maxFileSize); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Failed to parse multipart form")
		return
	}

	// Get target path
	targetPath := r.FormValue("path")
	if targetPath == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "path is required")
		return
	}

	// Check forbidden paths
	if fh.isForbiddenPath(targetPath) {
		writeError(w, http.StatusForbidden, "file_forbidden", "Target path is not allowed: "+targetPath)
		return
	}

	// Get file from form
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "file is required")
		return
	}
	defer file.Close()

	// Ensure target directory exists
	targetDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "Failed to create directory: "+err.Error())
		return
	}

	// Write file to target path
	dst, err := os.OpenFile(targetPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0755)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "Failed to create file: "+err.Error())
		return
	}
	defer dst.Close()

	written, err := io.Copy(dst, file)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "Failed to write file: "+err.Error())
		return
	}

	// Get optional mode/owner
	mode := r.FormValue("mode")
	if mode != "" {
		// Parse octal mode and apply
		var modeVal uint32
		fmt.Sscanf(mode, "%o", &modeVal)
		if modeVal > 0 {
			os.Chmod(targetPath, os.FileMode(modeVal))
		}
	}

	// Calculate checksum (simple approach: just report size for now)
	checksum := fmt.Sprintf("size:%d", written)

	resp := UploadResponse{
		Path:     targetPath,
		Size:     written,
		Checksum: checksum,
		Mode:     mode,
	}

	_ = header // avoid unused variable warning

	writeJSON(w, http.StatusOK, resp)
}

// HandleDownload handles GET /api/v1/file/download
func (fh *FileOpsHandler) HandleDownload(w http.ResponseWriter, r *http.Request) {
	// Validate session
	sessionID := r.Header.Get("X-Session-Id")
	if sessionID == "" {
		writeError(w, http.StatusUnauthorized, "missing_session", "X-Session-Id header is required")
		return
	}

	_, err := fh.sessionManager.Get(sessionID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "session_invalid", err.Error())
		return
	}

	// Get file path
	filePath := r.URL.Query().Get("path")
	if filePath == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "path parameter is required")
		return
	}

	// Check forbidden paths
	if fh.isForbiddenPath(filePath) {
		writeError(w, http.StatusForbidden, "file_forbidden", "Requested path is not allowed: "+filePath)
		return
	}

	// Open file
	file, err := os.Open(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			writeError(w, http.StatusNotFound, "file_not_found", "File not found: "+filePath)
		} else {
			writeError(w, http.StatusInternalServerError, "internal_error", "Failed to open file: "+err.Error())
		}
		return
	}
	defer file.Close()

	// Get file info
	stat, err := file.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "Failed to stat file: "+err.Error())
		return
	}

	// Set response headers
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-File-Size", fmt.Sprintf("%d", stat.Size()))
	w.Header().Set("X-File-Checksum", fmt.Sprintf("size:%d", stat.Size()))
	w.Header().Set("X-File-Mode", fmt.Sprintf("%04o", stat.Mode().Perm()))

	// Support Range requests for resumable downloads
	http.ServeContent(w, r, filepath.Base(filePath), stat.ModTime(), file)
}

// isForbiddenPath checks if a path is in the forbidden list
func (fh *FileOpsHandler) isForbiddenPath(path string) bool {
	cleanPath := filepath.Clean(path)
	for _, fp := range fh.forbiddenPaths {
		cleanForbidden := filepath.Clean(fp)
		if strings.HasPrefix(cleanPath, cleanForbidden) {
			return true
		}
		if cleanPath == cleanForbidden {
			return true
		}
	}
	return false
}
