package auth

import "errors"

var (
	// ErrInvalidToken is returned when the provided token is not valid
	ErrInvalidToken = errors.New("invalid token")

	// ErrSessionNotFound is returned when the session ID does not exist
	ErrSessionNotFound = errors.New("session not found")

	// ErrSessionExpired is returned when the session has expired
	ErrSessionExpired = errors.New("session expired")

	// ErrMaxSessionsReached is returned when the maximum number of sessions is reached
	ErrMaxSessionsReached = errors.New("maximum number of sessions reached")
)
