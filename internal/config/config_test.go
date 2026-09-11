package config

import "testing"

func TestDefaultConfigUsesV2LocalFirstDefaults(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Proxy.ListenAddr != ":8080" || cfg.Proxy.BackendAddr != "127.0.0.1:80" {
		t.Fatalf("unexpected proxy defaults: %#v", cfg.Proxy)
	}
	if cfg.AI.Enabled {
		t.Fatal("AI must be disabled by default in V2")
	}
}

func TestValidateGeneratesSecretForPlaceholder(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.Dashboard.JWTSecret == "ZhiYu-WAF-secret-change-me" || cfg.Dashboard.JWTSecret == "" {
		t.Fatalf("expected generated dashboard secret, got %q", cfg.Dashboard.JWTSecret)
	}
}

func TestIsWeakJWTSecret(t *testing.T) {
	// Every value here is either shipped in this repository or guessable, so
	// accepting any of them would let an attacker forge admin tokens.
	for _, weak := range []string{
		"",
		"   ",
		"ZhiYu-WAF-secret-change-me",
		"change-me-in-production",
		"CHANGE-ME-IN-PRODUCTION",
		"changeme",
		"secret",
		"too-short",
	} {
		if !IsWeakJWTSecret(weak) {
			t.Errorf("IsWeakJWTSecret(%q) = false, want true", weak)
		}
	}

	const strong = "9f2c1d0e4b7a6c8f3e5d1a2b4c6d8e0f"
	if IsWeakJWTSecret(strong) {
		t.Errorf("IsWeakJWTSecret(%q) = true, want false", strong)
	}
}

func TestValidateReplacesEmptySecret(t *testing.T) {
	cfg := DefaultConfig()
	// A config file that omits dashboard.jwt_secret must not leave the
	// dashboard unsigned.
	cfg.Dashboard.JWTSecret = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if IsWeakJWTSecret(cfg.Dashboard.JWTSecret) {
		t.Fatalf("expected a strong generated secret, got %q", cfg.Dashboard.JWTSecret)
	}
}

func TestEnsureStrongJWTSecretKeepsStrongValue(t *testing.T) {
	const strong = "9f2c1d0e4b7a6c8f3e5d1a2b4c6d8e0f"
	cfg := DefaultConfig()
	cfg.Dashboard.JWTSecret = strong

	if cfg.EnsureStrongJWTSecret() {
		t.Fatal("EnsureStrongJWTSecret must not replace an already-strong secret")
	}
	if cfg.Dashboard.JWTSecret != strong {
		t.Fatalf("secret was modified: %q", cfg.Dashboard.JWTSecret)
	}
}
