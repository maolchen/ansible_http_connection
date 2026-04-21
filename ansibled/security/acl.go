package security

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ACL controls command execution permissions
type ACL struct {
	mode          string   // blacklist, whitelist, none
	blacklist     []string
	whitelist     []string
	filterRegexps []*regexp.Regexp
}

// NewACL creates a new ACL with the given configuration
func NewACL(mode string, blacklist, whitelist, filterRegex []string) (*ACL, error) {
	acl := &ACL{
		mode:      mode,
		blacklist: blacklist,
		whitelist: whitelist,
	}

	// Compile regex patterns
	for _, pattern := range filterRegex {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("compile filter regex '%s': %w", pattern, err)
		}
		acl.filterRegexps = append(acl.filterRegexps, re)
	}

	return acl, nil
}

// Check validates whether a command is allowed to execute
func (a *ACL) Check(command string, sudo bool, sudoUser string) error {
	switch a.mode {
	case "none":
		return nil
	case "blacklist":
		return a.checkBlacklist(command)
	case "whitelist":
		return a.checkWhitelist(command)
	default:
		return nil
	}
}

// checkBlacklist checks if a command matches any blacklist pattern
func (a *ACL) checkBlacklist(command string) error {
	lowerCmd := strings.ToLower(command)

	for _, blocked := range a.blacklist {
		if strings.Contains(lowerCmd, strings.ToLower(blocked)) {
			return fmt.Errorf("command blocked by blacklist rule: %s", blocked)
		}
	}

	// Check regex patterns
	for _, re := range a.filterRegexps {
		if re.MatchString(command) {
			return fmt.Errorf("command blocked by filter regex: %s", re.String())
		}
	}

	return nil
}

// checkWhitelist checks if a command matches any whitelist pattern
func (a *ACL) checkWhitelist(command string) error {
	for _, allowed := range a.whitelist {
		if strings.Contains(command, allowed) {
			return nil
		}
	}

	for _, re := range a.filterRegexps {
		if re.MatchString(command) {
			return nil
		}
	}

	return fmt.Errorf("command not in whitelist: %s", command)
}

// IsPathAllowed checks if a file path is allowed for operations
func (a *ACL) IsPathAllowed(path string, forbiddenPaths []string) error {
	cleanPath := filepath.Clean(path)
	for _, fp := range forbiddenPaths {
		cleanForbidden := filepath.Clean(fp)
		if strings.HasPrefix(cleanPath, cleanForbidden) {
			return fmt.Errorf("path is forbidden: %s", path)
		}
	}
	return nil
}

// IsPathInAllowedDirs checks if a path is within allowed directories
func (a *ACL) IsPathInAllowedDirs(path string, allowedPaths []string) bool {
	if len(allowedPaths) == 0 {
		return true // no restrictions
	}

	cleanPath := filepath.Clean(path)
	for _, allowed := range allowedPaths {
		cleanAllowed := filepath.Clean(allowed)
		if strings.HasPrefix(cleanPath, cleanAllowed) {
			return true
		}
	}
	return false
}

// EnsureDir ensures a directory exists for a file path
func EnsureDir(path string) error {
	dir := filepath.Dir(path)
	return os.MkdirAll(dir, 0755)
}
