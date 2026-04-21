package auth

import "strings"

// TokenValidator validates authentication tokens
type TokenValidator struct {
	validTokens map[string]bool
}

// NewTokenValidator creates a new TokenValidator from a list of valid tokens
func NewTokenValidator(tokens []string) *TokenValidator {
	tokenMap := make(map[string]bool, len(tokens))
	for _, t := range tokens {
		trimmed := strings.TrimSpace(t)
		if trimmed != "" {
			tokenMap[trimmed] = true
		}
	}
	return &TokenValidator{validTokens: tokenMap}
}

// Validate checks if the given token is valid
func (tv *TokenValidator) Validate(token string) bool {
	if token == "" {
		return false
	}
	return tv.validTokens[token]
}
