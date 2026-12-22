package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type OID4VPFlow struct {
	VerifierSessionID string
	AuthorizationURL  string
	Preset            string
}

type UserSession struct {
	UserID    uuid.UUID
	Method    string // "oid4vp" or "passkey"
	CreatedAt time.Time
}

func (s *Store) PutOID4VPFlow(ctx context.Context, flowID string, flow OID4VPFlow, ttl time.Duration) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO oid4vp_flows (flow_id, verifier_session_id, authorization_url, preset, expires_at)
		VALUES ($1, $2, $3, $4, NOW() + $5::interval)
		ON CONFLICT (flow_id) DO UPDATE SET
			verifier_session_id = EXCLUDED.verifier_session_id,
			authorization_url   = EXCLUDED.authorization_url,
			preset              = EXCLUDED.preset,
			expires_at          = EXCLUDED.expires_at
	`, flowID, flow.VerifierSessionID, flow.AuthorizationURL, flow.Preset, ttl)
	if err != nil {
		return fmt.Errorf("put oid4vp flow: %w", err)
	}
	return nil
}

func (s *Store) GetOID4VPFlow(ctx context.Context, flowID string) (OID4VPFlow, error) {
	var flow OID4VPFlow
	err := s.pool.QueryRow(ctx, `
		SELECT verifier_session_id, authorization_url, preset
		FROM oid4vp_flows
		WHERE flow_id = $1 AND expires_at > NOW()
	`, flowID).Scan(&flow.VerifierSessionID, &flow.AuthorizationURL, &flow.Preset)
	if errors.Is(err, pgx.ErrNoRows) {
		return OID4VPFlow{}, ErrNotFound
	}
	if err != nil {
		return OID4VPFlow{}, fmt.Errorf("get oid4vp flow: %w", err)
	}
	return flow, nil
}

func (s *Store) DeleteOID4VPFlow(ctx context.Context, flowID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM oid4vp_flows WHERE flow_id = $1`, flowID)
	return err
}

func (s *Store) PutWebAuthnSession(ctx context.Context, kind, ref string, data *webauthn.SessionData, ttl time.Duration) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO webauthn_challenges (ref, kind, session_data, expires_at)
		VALUES ($1, $2, $3, NOW() + $4::interval)
	`, ref, kind, b, ttl)
	if err != nil {
		return fmt.Errorf("put webauthn challenge: %w", err)
	}
	return nil
}

// ConsumeWebAuthnSession atomically deletes and returns the challenge to prevent replay.
func (s *Store) ConsumeWebAuthnSession(ctx context.Context, kind, ref string) (*webauthn.SessionData, error) {
	var b []byte
	err := s.pool.QueryRow(ctx, `
		DELETE FROM webauthn_challenges
		WHERE ref = $1 AND kind = $2 AND expires_at > NOW()
		RETURNING session_data
	`, ref, kind).Scan(&b)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("consume webauthn challenge: %w", err)
	}
	var data webauthn.SessionData
	if err := json.Unmarshal(b, &data); err != nil {
		return nil, err
	}
	return &data, nil
}

func (s *Store) CreateUserSession(ctx context.Context, userID uuid.UUID, method string, ttl time.Duration) (string, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO user_sessions (token, user_id, method, expires_at)
		VALUES ($1, $2, $3, NOW() + $4::interval)
	`, token, userID, method, ttl)
	if err != nil {
		return "", fmt.Errorf("create user session: %w", err)
	}
	return token, nil
}

func (s *Store) GetUserSession(ctx context.Context, token string) (UserSession, error) {
	var sess UserSession
	err := s.pool.QueryRow(ctx, `
		SELECT user_id, method, created_at
		FROM user_sessions
		WHERE token = $1 AND expires_at > NOW()
	`, token).Scan(&sess.UserID, &sess.Method, &sess.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return UserSession{}, ErrNotFound
	}
	if err != nil {
		return UserSession{}, fmt.Errorf("get user session: %w", err)
	}
	return sess, nil
}

func (s *Store) DeleteUserSession(ctx context.Context, token string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM user_sessions WHERE token = $1`, token)
	return err
}

func (s *Store) SweepExpired(ctx context.Context) error {
	for _, q := range []string{
		`DELETE FROM oid4vp_flows WHERE expires_at <= NOW()`,
		`DELETE FROM webauthn_challenges WHERE expires_at <= NOW()`,
		`DELETE FROM user_sessions WHERE expires_at <= NOW()`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

func randomToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
