package dashboard

import (
	"log"
	"net/http"
	"time"

	"github.com/google/uuid"

	"zhiyuwaf/internal/model"
)

// auditActor returns the authenticated username for the current request so the
// audit trail records who acted instead of a fixed placeholder. Handlers reached
// without an authenticated user (a rejected login, for example) are attributed
// to "anonymous".
func auditActor(r *http.Request) string {
	if username, ok := r.Context().Value(contextKeyUserID).(string); ok && username != "" {
		return username
	}
	return "anonymous"
}

func (s *Server) recordAudit(actor, clientIP, action, status, detail string) {
	if actor == "" {
		actor = "system"
	}
	if clientIP == "" {
		clientIP = "-"
	}
	event := model.AuditEvent{
		ID:        uuid.New().String(),
		Timestamp: time.Now(),
		Actor:     actor,
		ClientIP:  clientIP,
		Action:    action,
		Status:    status,
		Detail:    detail,
	}
	if err := s.store.InsertAuditEvent(event); err != nil {
		log.Printf("failed to save audit event: %v", err)
	}
}
