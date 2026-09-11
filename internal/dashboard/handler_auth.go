package dashboard

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zhiyuwaf/internal/clientip"
)

type loginAttempt struct {
	count   int
	lockEnd time.Time
	lastTry time.Time
}

var (
	loginAttempts = make(map[string]*loginAttempt)
	loginMu       sync.Mutex
)

const (
	maxLoginAttempts  = 5
	lockDuration      = 15 * time.Minute
	attemptWindow     = 5 * time.Minute
	minPasswordLength = 12
)

func checkLoginRateLimit(ip string) bool {
	loginMu.Lock()
	defer loginMu.Unlock()

	attempt, exists := loginAttempts[ip]
	if !exists {
		return true
	}

	now := time.Now()
	// Check if currently locked
	if now.Before(attempt.lockEnd) {
		return false
	}
	// Reset if window expired
	if now.Sub(attempt.lastTry) > attemptWindow {
		attempt.count = 0
	}
	return true
}

func recordLoginFailure(ip string) (locked bool) {
	loginMu.Lock()
	defer loginMu.Unlock()

	attempt, exists := loginAttempts[ip]
	if !exists {
		attempt = &loginAttempt{}
		loginAttempts[ip] = attempt
	}

	now := time.Now()
	if now.Sub(attempt.lastTry) > attemptWindow {
		attempt.count = 1
	} else {
		attempt.count++
	}
	attempt.lastTry = now

	if attempt.count >= maxLoginAttempts {
		attempt.lockEnd = now.Add(lockDuration)
		return true
	}
	return false
}

func clearLoginAttempts(ip string) {
	loginMu.Lock()
	defer loginMu.Unlock()
	delete(loginAttempts, ip)
}

// syncAdminPasswordHash keeps the legacy setup value and an existing admin
// user record aligned. The legacy key remains for safe migration, but regular
// login must not be broken by a stale users.password_hash.
func (s *Server) syncAdminPasswordHash(hash string) error {
	if err := s.store.SetSetting("admin_password_hash", hash); err != nil {
		return err
	}
	user, err := s.store.GetUserByUsername("admin")
	if err != nil || user == nil {
		return nil
	}
	return s.store.UpdateUserPassword(user.ID, hash)
}

func init() {
	// Periodically clean up stale login attempt entries to prevent memory leaks
	go func() {
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			loginMu.Lock()
			now := time.Now()
			for ip, attempt := range loginAttempts {
				if now.Sub(attempt.lastTry) > 2*attemptWindow {
					delete(loginAttempts, ip)
				}
			}
			loginMu.Unlock()
		}
	}()
}

// timingEqualizerHash is verified against when no stored credential exists, so a
// login attempt for a non-existent account costs the same as one for an existing
// account. Without it response latency reveals which usernames exist.
var timingEqualizerHash = func() []byte {
	hash, err := bcrypt.GenerateFromPassword([]byte("zhiyu-waf-timing-equalizer"), bcrypt.DefaultCost)
	if err != nil {
		return nil
	}
	return hash
}()

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	clientIP := dashboardClientIP(r)

	if !checkLoginRateLimit(clientIP) {
		s.recordAudit(auditActor(r), clientIP, "login", "blocked", "too many failed attempts")
		http.Error(w, `{"error":"too many failed attempts, please try again later"}`, http.StatusTooManyRequests)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	username := req.Username
	user, err := s.store.GetUserByUsername(username)
	if err != nil || user == nil {
		// Fallback: check legacy admin_password_hash for migration
		storedHash := ""
		if username == "admin" {
			storedHash, _ = s.store.GetSetting("admin_password_hash")
		}
		if storedHash == "" {
			// There is no credential to verify against. Spend the bcrypt cost
			// anyway so an unknown account answers as slowly as a known one and
			// response latency cannot be used to enumerate usernames.
			_ = bcrypt.CompareHashAndPassword(timingEqualizerHash, []byte(req.Password))
		} else if bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(req.Password)) == nil {
			clearLoginAttempts(clientIP)
			s.recordAudit(username, clientIP, "login", "success", "dashboard login (legacy)")
			token, err := GenerateToken(s.cfg.Dashboard.JWTSecret, username, "admin")
			if err != nil {
				http.Error(w, `{"error":"failed to generate token"}`, http.StatusInternalServerError)
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"token": token})
			return
		}
		if locked := recordLoginFailure(clientIP); locked {
			log.Printf("IP %s locked due to too many failed login attempts", clientIP)
		}
		s.recordAudit(username, clientIP, "login", "failed", "invalid username")
		http.Error(w, `{"error":"invalid credentials"}`, http.StatusUnauthorized)
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		// Early V2 installations could retain a legacy admin_password_hash after
		// setup while the existing users.admin hash remained stale. Accept the
		// validated legacy value only for the admin account, then repair the
		// users record so all subsequent logins use one canonical credential.
		if username == "admin" {
			storedHash, _ := s.store.GetSetting("admin_password_hash")
			if storedHash != "" && bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(req.Password)) == nil {
				if syncErr := s.store.UpdateUserPassword(user.ID, storedHash); syncErr != nil {
					log.Printf("login: failed to repair stale admin password hash: %v", syncErr)
				}
				clearLoginAttempts(clientIP)
				s.recordAudit(username, clientIP, "login", "success", "dashboard login (legacy hash repaired)")
				token, tokenErr := GenerateToken(s.cfg.Dashboard.JWTSecret, user.Username, user.Role)
				if tokenErr != nil {
					http.Error(w, `{"error":"failed to generate token"}`, http.StatusInternalServerError)
					return
				}
				writeJSON(w, http.StatusOK, map[string]string{"token": token})
				return
			}
		}
		if locked := recordLoginFailure(clientIP); locked {
			log.Printf("IP %s locked due to too many failed login attempts", clientIP)
		}
		s.recordAudit(username, clientIP, "login", "failed", "invalid password")
		http.Error(w, `{"error":"invalid credentials"}`, http.StatusUnauthorized)
		return
	}

	clearLoginAttempts(clientIP)
	s.recordAudit(username, clientIP, "login", "success", "dashboard login")

	token, err := GenerateToken(s.cfg.Dashboard.JWTSecret, user.Username, user.Role)
	if err != nil {
		http.Error(w, `{"error":"failed to generate token"}`, http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

type ChangePasswordRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req ChangePasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	if len(req.NewPassword) < minPasswordLength {
		http.Error(w, `{"error":"password must be at least 12 characters"}`, http.StatusBadRequest)
		return
	}

	username, _ := r.Context().Value(contextKeyUserID).(string)
	if username == "" {
		http.Error(w, `{"error":"missing authenticated user"}`, http.StatusUnauthorized)
		return
	}

	user, err := s.store.GetUserByUsername(username)
	if err == nil && user != nil {
		if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.OldPassword)); err != nil {
			s.recordAudit(username, dashboardClientIP(r), "password_change", "failed", "old password incorrect")
			http.Error(w, `{"error":"old password incorrect"}`, http.StatusUnauthorized)
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
		if err != nil {
			http.Error(w, `{"error":"failed to hash password"}`, http.StatusInternalServerError)
			return
		}
		if err := s.store.UpdateUserPassword(user.ID, string(hash)); err != nil {
			http.Error(w, `{"error":"failed to save password"}`, http.StatusInternalServerError)
			return
		}

		// Keep the legacy setting in sync for upgraded single-admin deployments.
		if username == "admin" {
			_ = s.store.SetSetting("admin_password_hash", string(hash))
		}
		s.recordAudit(username, dashboardClientIP(r), "password_change", "success", "user password changed")
		writeJSON(w, http.StatusOK, map[string]string{"status": "password_changed"})
		return
	}

	// Backward compatibility for deployments that only have the legacy admin password.
	if username == "admin" {
		storedHash, _ := s.store.GetSetting("admin_password_hash")
		if storedHash == "" {
			http.Error(w, `{"error":"no password set"}`, http.StatusBadRequest)
			return
		}
		if err := bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(req.OldPassword)); err != nil {
			s.recordAudit(auditActor(r), dashboardClientIP(r), "password_change", "failed", "old password incorrect")
			http.Error(w, `{"error":"old password incorrect"}`, http.StatusUnauthorized)
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
		if err != nil {
			http.Error(w, `{"error":"failed to hash password"}`, http.StatusInternalServerError)
			return
		}
		if err := s.store.SetSetting("admin_password_hash", string(hash)); err != nil {
			http.Error(w, `{"error":"failed to save password"}`, http.StatusInternalServerError)
			return
		}
		s.recordAudit(auditActor(r), dashboardClientIP(r), "password_change", "success", "admin password changed")
		writeJSON(w, http.StatusOK, map[string]string{"status": "password_changed"})
		return
	}

	if err != nil {
		log.Printf("password change user lookup failed for %s: %v", username, err)
	}
	http.Error(w, `{"error":"user not found"}`, http.StatusBadRequest)
}

// dashboardClientIP returns the address used for login rate limiting and audit
// attribution. Forwarding headers are honoured only for a loopback peer, so a
// request arriving directly from a client can never nominate its own address.
func dashboardClientIP(r *http.Request) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	peer := net.ParseIP(host)
	if peer == nil || !peer.IsLoopback() {
		return host
	}

	isLoopback := func(ip net.IP) bool { return ip.IsLoopback() }
	return clientip.FromForwardedHeaders(r.Header, peer, isLoopback).String()
}
