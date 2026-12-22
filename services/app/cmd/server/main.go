package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	qrcode "github.com/skip2/go-qrcode"

	"github.com/HouseK/waltid-railway-verifier/app/internal/auth"
	"github.com/HouseK/waltid-railway-verifier/app/internal/config"
	"github.com/HouseK/waltid-railway-verifier/app/internal/store"
	"github.com/HouseK/waltid-railway-verifier/app/internal/verifier"
	"github.com/HouseK/waltid-railway-verifier/app/internal/web"
)

const (
	oid4vpFlowTTL   = 10 * time.Minute
	challengeTTL    = 5 * time.Minute
	userSessionTTL  = 24 * time.Hour
)

type server struct {
	cfg      config.Config
	log      *slog.Logger
	store    *store.Store
	verifier *verifier.Client
	webauthn *webauthn.WebAuthn
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.Load()
	if err != nil {
		logger.Error("config load failed", "err", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	st, err := store.New(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("postgres connect failed", "err", err)
		os.Exit(1)
	}
	defer st.Close()

	if err := st.Migrate(ctx); err != nil {
		logger.Error("postgres migrate failed", "err", err)
		os.Exit(1)
	}

	wa, err := auth.NewWebAuthn(cfg.RPDisplayName, cfg.RPID, cfg.RPOrigins)
	if err != nil {
		logger.Error("webauthn init failed", "err", err)
		os.Exit(1)
	}

	vc := verifier.NewClient(cfg.VerifierInternalURL, cfg.SubjectSalt, cfg.TrustedIssuers)
	walletProxy, err := verifier.NewWalletProxy(cfg.VerifierInternalURL)
	if err != nil {
		logger.Error("wallet proxy init failed", "err", err)
		os.Exit(1)
	}

	srv := &server{
		cfg:      cfg,
		log:      logger,
		store:    st,
		verifier: vc,
		webauthn: wa,
	}

	sweepCtx, sweepCancel := context.WithCancel(context.Background())
	defer sweepCancel()
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-sweepCtx.Done():
				return
			case <-ticker.C:
				if err := st.SweepExpired(sweepCtx); err != nil {
					logger.Warn("ephemeral_sweep_failed", "err", err)
				}
			}
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", srv.handleHealthz)
	mux.HandleFunc("GET /readyz", srv.handleReadyz)

	// Wallet-facing OID4VP 1.0 endpoints strictly allowlisted to /{id}/request and /{id}/response.
	mux.Handle("/verification-session/", walletProxy)

	// Application APIs
	mux.HandleFunc("GET /api/presets", srv.handlePresets)
	mux.HandleFunc("GET /api/me", srv.handleMe)
	mux.HandleFunc("POST /api/logout", srv.handleLogout)
	mux.HandleFunc("POST /api/oid4vp/start", srv.handleOID4VPStart)
	mux.HandleFunc("GET /api/oid4vp/status/{flowId}", srv.handleOID4VPStatus)
	mux.HandleFunc("GET /api/oid4vp/qr/{flowId}", srv.handleOID4VPQR)
	mux.HandleFunc("POST /api/passkeys/register/begin", srv.handlePasskeyRegisterBegin)
	mux.HandleFunc("POST /api/passkeys/register/finish", srv.handlePasskeyRegisterFinish)
	mux.HandleFunc("POST /api/passkeys/login/begin", srv.handlePasskeyLoginBegin)
	mux.HandleFunc("POST /api/passkeys/login/finish", srv.handlePasskeyLoginFinish)
	mux.HandleFunc("DELETE /api/passkeys/{id}", srv.handlePasskeyDelete)

	// Embedded reference UI
	mux.Handle("/", web.Handler())

	httpSrv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           srv.withLogging(srv.withSecurityHeaders(srv.withCSRFGuard(mux))),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info("server listening",
			"port", cfg.Port,
			"public_url", cfg.PublicURL,
			"rp_id", cfg.RPID,
			"verifier_internal_url", cfg.VerifierInternalURL,
		)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "err", err)
			os.Exit(1)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutdownCancel()
	logger.Info("shutting down")
	_ = httpSrv.Shutdown(shutdownCtx)
}

func (s *server) withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		if r.URL.Path != "/healthz" {
			s.log.Info("http_request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", sw.status,
				"duration_ms", time.Since(start).Milliseconds(),
			)
		}
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (sw *statusWriter) WriteHeader(code int) {
	sw.status = code
	sw.ResponseWriter.WriteHeader(code)
}

func (s *server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "publickey-credentials-get=(self), publickey-credentials-create=(self)")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		if s.cfg.CookieSecure {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// withCSRFGuard enforces same-origin on state-changing /api/* requests using
// Fetch Metadata (Sec-Fetch-Site) and Origin validation. Wallet-facing
// /verification-session/* routes are excluded because wallets post cross-origin.
func (s *server) withCSRFGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Method != http.MethodGet && r.Method != http.MethodHead {
			if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
				writeError(w, http.StatusForbidden, "cross-site request rejected")
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" && !strings.EqualFold(origin, s.cfg.PublicURL) {
				writeError(w, http.StatusForbidden, "origin mismatch")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	checks := map[string]string{"postgres": "ok", "verifier": "ok"}
	ok := true
	if err := s.store.Ping(ctx); err != nil {
		checks["postgres"] = err.Error()
		ok = false
	}
	if err := s.verifier.Ping(ctx); err != nil {
		checks["verifier"] = err.Error()
		ok = false
	}
	code := http.StatusOK
	if !ok {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, checks)
}

func (s *server) handlePresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, verifier.Presets())
}

func (s *server) currentSession(r *http.Request) (store.UserSession, *store.User, error) {
	c, err := r.Cookie(auth.SessionCookieName)
	if err != nil || c.Value == "" {
		return store.UserSession{}, nil, errors.New("not signed in")
	}
	sess, err := s.store.GetUserSession(r.Context(), c.Value)
	if err != nil {
		return store.UserSession{}, nil, err
	}
	u, err := s.store.GetUserByID(r.Context(), sess.UserID)
	if err != nil {
		return store.UserSession{}, nil, err
	}
	return sess, u, nil
}

func (s *server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess, u, err := s.currentSession(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "not signed in")
		return
	}
	type pkView struct {
		ID             string     `json:"id"`
		Label          string     `json:"label"`
		SignCount      uint32     `json:"sign_count"`
		BackupEligible bool       `json:"backup_eligible"`
		BackupState    bool       `json:"backup_state"`
		CloneWarning   bool       `json:"clone_warning"`
		CreatedAt      time.Time  `json:"created_at"`
		LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	}
	pks := make([]pkView, 0, len(u.Passkeys))
	for _, pk := range u.Passkeys {
		pks = append(pks, pkView{
			ID:             base64.RawURLEncoding.EncodeToString(pk.CredentialID),
			Label:          pk.Label,
			SignCount:      pk.SignCount,
			BackupEligible: pk.BackupEligible,
			BackupState:    pk.BackupState,
			CloneWarning:   pk.CloneWarning,
			CreatedAt:      pk.CreatedAt,
			LastUsedAt:     pk.LastUsedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":           u.ID,
		"subject_hash":      u.SubjectHash[:16] + "…",
		"display_name":      u.DisplayName,
		"credential_format": u.CredentialFormat,
		"credential_type":   u.CredentialType,
		"verified_issuer":   u.VerifiedIssuer,
		"age_over_18":       u.AgeOver18,
		"verified_at":       u.VerifiedAt,
		"auth_method":       sess.Method,
		"passkeys":          pks,
	})
}

func (s *server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.SessionCookieName); err == nil && c.Value != "" {
		_ = s.store.DeleteUserSession(r.Context(), c.Value)
	}
	auth.ClearSessionCookie(w, s.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, map[string]string{"status": "signed_out"})
}

func (s *server) handleOID4VPStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Preset   string `json:"preset"`
		FlowType string `json:"flow_type"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body)
	if body.Preset == "" {
		body.Preset = s.cfg.DefaultPreset
	}
	preset, ok := verifier.LookupPreset(body.Preset)
	if !ok {
		writeError(w, http.StatusBadRequest, "unknown preset")
		return
	}

	start := time.Now()
	created, err := s.verifier.CreateSession(r.Context(), preset, body.FlowType)
	if err != nil {
		s.log.Error("oid4vp_create_failed", "preset", preset.ID, "err", err)
		writeError(w, http.StatusBadGateway, "failed to create verification session")
		return
	}

	flowID := uuid.NewString()
	if err := s.store.PutOID4VPFlow(r.Context(), flowID, store.OID4VPFlow{
		VerifierSessionID: created.SessionID,
		AuthorizationURL:  created.AuthorizationURL(),
		Preset:            preset.ID,
	}, oid4vpFlowTTL); err != nil {
		s.log.Error("oid4vp_cache_failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to persist verification flow")
		return
	}

	s.log.Info("oid4vp_session_created",
		"flow_id", flowID,
		"preset", preset.ID,
		"duration_ms", time.Since(start).Milliseconds(),
	)

	writeJSON(w, http.StatusOK, map[string]string{
		"flow_id":           flowID,
		"authorization_url": created.AuthorizationURL(),
		"qr_url":            "/api/oid4vp/qr/" + flowID,
	})
}

func (s *server) handleOID4VPQR(w http.ResponseWriter, r *http.Request) {
	flowID := r.PathValue("flowId")
	flow, err := s.store.GetOID4VPFlow(r.Context(), flowID)
	if err != nil || flow.AuthorizationURL == "" {
		http.NotFound(w, r)
		return
	}
	png, err := qrcode.Encode(flow.AuthorizationURL, qrcode.Medium, 256)
	if err != nil {
		http.Error(w, "qr generation failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}

func (s *server) handleOID4VPStatus(w http.ResponseWriter, r *http.Request) {
	flowID := r.PathValue("flowId")
	flow, err := s.store.GetOID4VPFlow(r.Context(), flowID)
	if err != nil {
		writeError(w, http.StatusNotFound, "verification flow not found or expired")
		return
	}

	info, err := s.verifier.GetSessionInfo(r.Context(), flow.VerifierSessionID)
	if err != nil {
		s.log.Error("oid4vp_info_failed", "flow_id", flowID, "err", err)
		writeError(w, http.StatusBadGateway, "failed to query verifier")
		return
	}

	if info.Status != "SUCCESSFUL" {
		if info.Status == "FAILED" || info.Status == "EXPIRED" {
			_ = s.store.RecordAudit(r.Context(), flow.VerifierSessionID, nil, flow.Preset, info.Status, false)
			_ = s.store.DeleteOID4VPFlow(r.Context(), flowID)
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"status": info.Status,
			"reason": info.StatusReason,
		})
		return
	}

	preset, _ := verifier.LookupPreset(flow.Preset)
	claims, err := s.verifier.ExtractMinimizedClaims(info, preset.Format)
	if err != nil {
		s.log.Warn("oid4vp_policy_rejected", "flow_id", flowID, "err", err)
		_ = s.store.RecordAudit(r.Context(), flow.VerifierSessionID, nil, flow.Preset, "REJECTED", false)
		_ = s.verifier.PurgePII(r.Context(), flow.VerifierSessionID)
		_ = s.store.DeleteOID4VPFlow(r.Context(), flowID)
		writeError(w, http.StatusForbidden, err.Error())
		return
	}

	user, err := s.store.UpsertVerifiedUser(r.Context(), store.VerifiedIdentity{
		SubjectHash:      claims.SubjectHash,
		DisplayName:      claims.DisplayName,
		CredentialFormat: claims.CredentialFormat,
		CredentialType:   claims.CredentialType,
		VerifiedIssuer:   claims.Issuer,
		AgeOver18:        claims.AgeOver18,
	})
	if err != nil {
		s.log.Error("upsert_user_failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to save verified identity")
		return
	}

	_ = s.store.RecordAudit(r.Context(), flow.VerifierSessionID, &user.ID, flow.Preset, "SUCCESSFUL", true)
	if err := s.verifier.PurgePII(r.Context(), flow.VerifierSessionID); err != nil {
		s.log.Warn("oid4vp_pii_purge_failed", "session_id", flow.VerifierSessionID, "err", err)
	}
	_ = s.store.DeleteOID4VPFlow(r.Context(), flowID)

	sessToken, err := s.store.CreateUserSession(r.Context(), user.ID, "oid4vp", userSessionTTL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	auth.SetSessionCookie(w, sessToken, s.cfg.CookieSecure, userSessionTTL)

	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "SUCCESSFUL",
		"user_id": user.ID,
	})
}

func (s *server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	_, user, err := s.currentSession(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "verify with your wallet or sign in before binding a passkey")
		return
	}

	opts, sessionData, err := s.webauthn.BeginRegistration(user)
	if err != nil {
		s.log.Error("webauthn_begin_register_failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to begin passkey registration")
		return
	}

	ref := uuid.NewString()
	if err := s.store.PutWebAuthnSession(r.Context(), "reg", ref, sessionData, challengeTTL); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store challenge")
		return
	}
	auth.SetChallengeCookie(w, ref, s.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, opts)
}

func (s *server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	_, user, err := s.currentSession(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "not signed in")
		return
	}
	c, err := r.Cookie(auth.ChallengeCookie)
	if err != nil || c.Value == "" {
		writeError(w, http.StatusBadRequest, "missing challenge cookie")
		return
	}

	sessionData, err := s.store.ConsumeWebAuthnSession(r.Context(), "reg", c.Value)
	auth.ClearChallengeCookie(w, s.cfg.CookieSecure)
	if err != nil {
		writeError(w, http.StatusBadRequest, "challenge expired or already used")
		return
	}

	cred, err := s.webauthn.FinishRegistration(user, *sessionData, r)
	if err != nil {
		s.log.Warn("webauthn_finish_register_failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusBadRequest, "passkey verification failed: "+err.Error())
		return
	}

	label := strings.TrimSpace(r.URL.Query().Get("label"))
	if len(label) > 64 {
		label = label[:64]
	}
	if err := s.store.SavePasskey(r.Context(), user.ID, cred, label); err != nil {
		s.log.Error("save_passkey_failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to save passkey")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "bound"})
}

func (s *server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	opts, sessionData, err := s.webauthn.BeginDiscoverableLogin()
	if err != nil {
		s.log.Error("webauthn_begin_login_failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to begin passkey login")
		return
	}
	ref := uuid.NewString()
	if err := s.store.PutWebAuthnSession(r.Context(), "login", ref, sessionData, challengeTTL); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store challenge")
		return
	}
	auth.SetChallengeCookie(w, ref, s.cfg.CookieSecure)
	writeJSON(w, http.StatusOK, opts)
}

func (s *server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(auth.ChallengeCookie)
	if err != nil || c.Value == "" {
		writeError(w, http.StatusBadRequest, "missing challenge cookie")
		return
	}
	sessionData, err := s.store.ConsumeWebAuthnSession(r.Context(), "login", c.Value)
	auth.ClearChallengeCookie(w, s.cfg.CookieSecure)
	if err != nil {
		writeError(w, http.StatusBadRequest, "challenge expired or already used")
		return
	}

	var matchedUser *store.User
	cred, err := s.webauthn.FinishDiscoverableLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		if len(userHandle) == 16 {
			if uid, err := uuid.FromBytes(userHandle); err == nil {
				u, err := s.store.GetUserByID(r.Context(), uid)
				if err == nil {
					matchedUser = u
					return u, nil
				}
			}
		}
		u, err := s.store.GetUserByCredentialID(r.Context(), rawID)
		if err != nil {
			return nil, err
		}
		matchedUser = u
		return u, nil
	}, *sessionData, r)
	if err != nil || matchedUser == nil {
		s.log.Warn("webauthn_finish_login_failed", "err", err)
		writeError(w, http.StatusUnauthorized, "passkey login failed")
		return
	}

	if cred.Authenticator.CloneWarning {
		s.log.Warn("webauthn_clone_warning", "user_id", matchedUser.ID)
	}
	if err := s.store.UpdatePasskeyUsage(r.Context(), cred); err != nil {
		s.log.Warn("update_passkey_usage_failed", "err", err)
	}

	sessToken, err := s.store.CreateUserSession(r.Context(), matchedUser.ID, "passkey", userSessionTTL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	auth.SetSessionCookie(w, sessToken, s.cfg.CookieSecure, userSessionTTL)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "signed_in",
		"user_id": matchedUser.ID,
	})
}

func (s *server) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) {
	_, user, err := s.currentSession(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "not signed in")
		return
	}
	credID, err := base64.RawURLEncoding.DecodeString(r.PathValue("id"))
	if err != nil || len(credID) == 0 {
		writeError(w, http.StatusBadRequest, "invalid credential id")
		return
	}
	if err := s.store.DeletePasskey(r.Context(), user.ID, credID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "passkey not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete passkey")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
