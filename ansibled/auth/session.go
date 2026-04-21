package auth

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// Session represents an authenticated session
type Session struct {
	ID        string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// SessionManager manages active sessions
type SessionManager struct {
	mu          sync.RWMutex
	sessions    map[string]*Session
	timeout     time.Duration
	maxSessions int
}

// NewSessionManager creates a new SessionManager
func NewSessionManager(timeout time.Duration, maxSessions int) *SessionManager {
	sm := &SessionManager{
		sessions:    make(map[string]*Session),
		timeout:     timeout,
		maxSessions: maxSessions,
	}
	// Start cleanup goroutine
	go sm.cleanupLoop()
	return sm
}

// Create creates a new session and returns the session ID
func (sm *SessionManager) Create() (*Session, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Check max sessions
	if len(sm.sessions) >= sm.maxSessions {
		// Try to evict expired sessions first
		sm.evictExpired()
		if len(sm.sessions) >= sm.maxSessions {
			return nil, ErrMaxSessionsReached
		}
	}

	id, err := generateSessionID()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	session := &Session{
		ID:        id,
		CreatedAt: now,
		ExpiresAt: now.Add(sm.timeout),
	}
	sm.sessions[id] = session
	return session, nil
}

// Get retrieves a session by ID. Returns ErrSessionNotFound if not found or expired.
func (sm *SessionManager) Get(id string) (*Session, error) {
	sm.mu.RLock()
	session, ok := sm.sessions[id]
	sm.mu.RUnlock()

	if !ok {
		return nil, ErrSessionNotFound
	}

	if time.Now().After(session.ExpiresAt) {
		sm.Delete(id)
		return nil, ErrSessionExpired
	}

	return session, nil
}

// Refresh extends the session expiry time
func (sm *SessionManager) Refresh(id string) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	session, ok := sm.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}

	if time.Now().After(session.ExpiresAt) {
		delete(sm.sessions, id)
		return ErrSessionExpired
	}

	session.ExpiresAt = time.Now().Add(sm.timeout)
	return nil
}

// Delete removes a session
func (sm *SessionManager) Delete(id string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	delete(sm.sessions, id)
}

// Count returns the number of active sessions
func (sm *SessionManager) Count() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return len(sm.sessions)
}

// evictExpired removes all expired sessions (must be called with write lock held)
func (sm *SessionManager) evictExpired() {
	now := time.Now()
	for id, session := range sm.sessions {
		if now.After(session.ExpiresAt) {
			delete(sm.sessions, id)
		}
	}
}

// cleanupLoop periodically removes expired sessions
func (sm *SessionManager) cleanupLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		sm.mu.Lock()
		sm.evictExpired()
		sm.mu.Unlock()
	}
}

// generateSessionID generates a cryptographically secure random session ID
func generateSessionID() (string, error) {
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return "sid-" + hex.EncodeToString(bytes), nil
}
