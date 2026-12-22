package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/HouseK/waltid-railway-verifier/app/internal/config"
)

func TestSecurityHeadersAndCSRFGuard(t *testing.T) {
	srv := &server{
		cfg: config.Config{
			PublicURL:    "https://verifier.example.com",
			CookieSecure: true,
		},
	}

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := srv.withSecurityHeaders(srv.withCSRFGuard(okHandler))

	// Same-origin API POST succeeds and sets strict security headers.
	req := httptest.NewRequest(http.MethodPost, "/api/oid4vp/start", nil)
	req.Header.Set("Origin", "https://verifier.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("same-origin POST: got %d, want 200", rec.Code)
	}
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("missing HSTS header")
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP header")
	}

	// Cross-site API POST is rejected.
	badReq := httptest.NewRequest(http.MethodPost, "/api/logout", nil)
	badReq.Header.Set("Origin", "https://evil.example")
	badReq.Header.Set("Sec-Fetch-Site", "cross-site")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST: got %d, want 403", badRec.Code)
	}

	// Wallet cross-origin POST to /verification-session/* is allowed through CSRF guard.
	walletReq := httptest.NewRequest(http.MethodPost, "/verification-session/abc12345/response", nil)
	walletReq.Header.Set("Origin", "https://wallet.example")
	walletReq.Header.Set("Sec-Fetch-Site", "cross-site")
	walletRec := httptest.NewRecorder()
	h.ServeHTTP(walletRec, walletReq)
	if walletRec.Code != http.StatusOK {
		t.Fatalf("wallet POST: got %d, want 200", walletRec.Code)
	}
}
