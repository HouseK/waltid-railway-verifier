package config

import (
	"testing"
)

func TestLoadFromRailwayEnv(t *testing.T) {
	t.Setenv("PORT", "8080")
	t.Setenv("RAILWAY_PUBLIC_DOMAIN", "verifier.up.railway.app")
	t.Setenv("APP_PUBLIC_URL", "")
	t.Setenv("RP_ID", "")
	t.Setenv("COOKIE_SECURE", "")
	t.Setenv("DATABASE_URL", "postgresql://postgres:secret@postgres.railway.internal:5432/railway")
	t.Setenv("TRUSTED_ISSUERS", "https://pid.example.gov, did:web:issuer.example.org")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PublicURL != "https://verifier.up.railway.app" {
		t.Fatalf("PublicURL = %q", cfg.PublicURL)
	}
	if cfg.RPID != "verifier.up.railway.app" {
		t.Fatalf("RPID = %q", cfg.RPID)
	}
	if !cfg.CookieSecure {
		t.Fatal("expected CookieSecure=true for https PublicURL")
	}
	if len(cfg.TrustedIssuers) != 2 {
		t.Fatalf("expected 2 trusted issuers, got %v", cfg.TrustedIssuers)
	}
}
