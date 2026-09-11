package dashboard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type contextKey string

const (
	contextKeyUserID   contextKey = "user_id"
	contextKeyUserRole contextKey = "user_role"
)

// JWTAuth validates bearer tokens against a secret that is fixed at call time.
// Prefer JWTAuthFunc in the server so the secret is read per request: the
// secret can be replaced by applyEnvOverrides() after the router is built, and
// a value captured here would then disagree with the one used to sign tokens.
func JWTAuth(secret string) func(http.Handler) http.Handler {
	return JWTAuthFunc(func() string { return secret })
}

// JWTAuthFunc validates bearer tokens against the secret returned by getSecret
// at request time. Reading lazily keeps token verification and token issuance
// (which reads s.cfg.Dashboard.JWTSecret directly) on the same value even when
// the secret is set from the environment after the router has been built.
func JWTAuthFunc(getSecret func() string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				http.Error(w, `{"error":"missing authorization header"}`, http.StatusUnauthorized)
				return
			}
			tokenStr := strings.TrimPrefix(authHeader, "Bearer ")
			secret := getSecret()
			if secret == "" {
				// An empty key would validate any token signed with the empty
				// key, so refuse to authenticate rather than accept everyone.
				http.Error(w, `{"error":"authentication is not configured"}`, http.StatusUnauthorized)
				return
			}
			token, err := jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) {
				return []byte(secret), nil
			}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
			if err != nil || !token.Valid {
				http.Error(w, `{"error":"invalid token"}`, http.StatusUnauthorized)
				return
			}
			claims, ok := token.Claims.(jwt.MapClaims)
			if !ok {
				http.Error(w, `{"error":"invalid claims"}`, http.StatusUnauthorized)
				return
			}
			ctx := context.WithValue(r.Context(), contextKeyUserID, claims["sub"])
			if role, ok := claims["role"].(string); ok {
				ctx = context.WithValue(ctx, contextKeyUserRole, role)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireLocalCaller restricts a route to callers reaching the dashboard from the
// local host. The metrics endpoint is served without authentication and the
// dashboard binds every interface by default, so it must not be world-readable.
func RequireLocalCaller(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.RemoteAddr
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "metrics are restricted to local callers",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func RequireRole(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userRole, _ := r.Context().Value(contextKeyUserRole).(string)
			for _, allowed := range roles {
				if userRole == allowed {
					next.ServeHTTP(w, r)
					return
				}
			}
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "insufficient permissions",
				"code":  "forbidden",
			})
		})
	}
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func GenerateToken(secret, username, role string) (string, error) {
	if secret == "" {
		return "", errors.New("JWT secret is empty")
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub":  username,
		"role": role,
		"exp":  time.Now().Add(24 * time.Hour).Unix(),
		"iat":  time.Now().Unix(),
	})
	return token.SignedString([]byte(secret))
}
