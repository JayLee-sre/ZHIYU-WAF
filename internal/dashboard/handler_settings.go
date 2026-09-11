package dashboard

import (
	"encoding/json"
	"net/http"
)

// settingsSensitiveKeys are values that must never be returned to a browser.
// License credentials were intentionally removed in V2; only operational
// secrets remain protected.
var settingsSensitiveKeys = map[string]bool{
	"admin_password_hash": true,
	"ai_openai_api_key":   true,
	"threatintel_api_key": true,
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.store.ListSettings()
	if err != nil {
		http.Error(w, `{"error":"failed to get settings"}`, http.StatusInternalServerError)
		return
	}
	cleaned := make(map[string]string)
	for key, value := range settings {
		if !settingsSensitiveKeys[key] {
			cleaned[key] = value
		}
	}
	cleaned["edition"] = "free"
	cleaned["all_features_enabled"] = "true"
	writeJSON(w, http.StatusOK, cleaned)
}

// settingsProtectedKeys covers values that must never be writable through the
// generic settings endpoint.
//
// Credentials (admin_password_hash, ai_openai_api_key, threatintel_api_key) have
// dedicated endpoints, ai_openai_base_url decides where the provider API key is
// sent, and setup_done gates the unauthenticated setup wizard — clearing it
// would re-open a path that can reset the administrator password.
var settingsProtectedKeys = map[string]bool{
	"admin_password_hash": true,
	"ai_openai_api_key":   true,
	"threatintel_api_key": true,
	"ai_openai_base_url":  true,
	"setup_done":          true,
}

// settingsWritableKeys is the allowlist of values the generic settings endpoint
// may persist. Anything else is rejected: an unlisted key would be stored with
// no reviewed reader, and whoever later trusts that key inherits a value the
// dashboard never validated.
var settingsWritableKeys = map[string]bool{
	// dynamic_protect is written by the dashboard's protection toggle.
	"dynamic_protect":    true,
	"ai_enabled":         true,
	"ai_provider":        true,
	"ai_openai_model":    true,
	"ai_async_timeout":   true,
	"ai_cache_ttl":       true,
	"ai_max_requests":    true,
	"ai_fail_open":       true,
	"ai_high_risk_paths": true,
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var settings map[string]string
	if err := json.NewDecoder(r.Body).Decode(&settings); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}

	// Validate the whole request before writing anything, so a caller is never
	// left believing an unsupported change was applied.
	for key := range settings {
		if settingsProtectedKeys[key] {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "该项需通过专用接口修改: " + key,
			})
			return
		}
		if !settingsWritableKeys[key] {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "不支持的设置项: " + key,
			})
			return
		}
	}

	for key, value := range settings {
		if err := s.store.SetSetting(key, value); err != nil {
			http.Error(w, `{"error":"failed to save settings"}`, http.StatusInternalServerError)
			return
		}
	}
	s.recordAudit(auditActor(r), dashboardClientIP(r), "settings_update", "success", "settings updated")
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleReloadConfig(w http.ResponseWriter, r *http.Request) {
	if s.OnConfigReload != nil {
		s.OnConfigReload()
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "reloaded",
		"message": "配置已重新加载",
	})
}
