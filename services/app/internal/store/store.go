package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

var ErrNotFound = errors.New("not found")

type User struct {
	ID               uuid.UUID
	SubjectHash      string
	DisplayName      string
	CredentialFormat string
	CredentialType   string
	VerifiedIssuer   string
	AgeOver18        *bool
	VerifiedAt       time.Time
	CreatedAt        time.Time
	Passkeys         []PasskeyRecord
}

type PasskeyRecord struct {
	CredentialID    []byte
	UserID          uuid.UUID
	PublicKey       []byte
	AttestationType string
	Transports      []string
	AAGUID          []byte
	SignCount       uint32
	CloneWarning    bool
	BackupEligible  bool
	BackupState     bool
	Label           string
	CreatedAt       time.Time
	LastUsedAt      *time.Time
}

func (u *User) WebAuthnID() []byte          { return u.ID[:] }
func (u *User) WebAuthnName() string        { return u.DisplayName }
func (u *User) WebAuthnDisplayName() string { return u.DisplayName }

func (u *User) WebAuthnCredentials() []webauthn.Credential {
	creds := make([]webauthn.Credential, 0, len(u.Passkeys))
	for _, pk := range u.Passkeys {
		transports := make([]protocol.AuthenticatorTransport, 0, len(pk.Transports))
		for _, t := range pk.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(t))
		}
		creds = append(creds, webauthn.Credential{
			ID:              pk.CredentialID,
			PublicKey:       pk.PublicKey,
			AttestationType: pk.AttestationType,
			Transport:       transports,
			Flags: webauthn.CredentialFlags{
				BackupEligible: pk.BackupEligible,
				BackupState:    pk.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:       pk.AAGUID,
				SignCount:    pk.SignCount,
				CloneWarning: pk.CloneWarning,
			},
		})
	}
	return creds
}

type Store struct {
	pool *pgxpool.Pool
}

func New(ctx context.Context, databaseURL string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.MaxConns = 10
	cfg.MinConns = 1
	cfg.MaxConnIdleTime = 5 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

func (s *Store) Migrate(ctx context.Context) error {
	sqlBytes, err := migrationsFS.ReadFile("migrations/001_init.sql")
	if err != nil {
		return fmt.Errorf("read migration: %w", err)
	}
	if _, err := s.pool.Exec(ctx, string(sqlBytes)); err != nil {
		return fmt.Errorf("apply migration: %w", err)
	}
	return nil
}

type VerifiedIdentity struct {
	SubjectHash      string
	DisplayName      string
	CredentialFormat string
	CredentialType   string
	VerifiedIssuer   string
	AgeOver18        *bool
}

func (s *Store) UpsertVerifiedUser(ctx context.Context, id VerifiedIdentity) (*User, error) {
	userID := uuid.New()
	var u User
	err := s.pool.QueryRow(ctx, `
		INSERT INTO users (id, subject_hash, display_name, credential_format, credential_type, verified_issuer, age_over_18, verified_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
		ON CONFLICT (subject_hash) DO UPDATE SET
			display_name      = EXCLUDED.display_name,
			credential_format = EXCLUDED.credential_format,
			credential_type   = EXCLUDED.credential_type,
			verified_issuer   = EXCLUDED.verified_issuer,
			age_over_18       = COALESCE(EXCLUDED.age_over_18, users.age_over_18),
			verified_at       = NOW()
		RETURNING id, subject_hash, display_name, credential_format, credential_type, verified_issuer, age_over_18, verified_at, created_at
	`, userID, id.SubjectHash, id.DisplayName, id.CredentialFormat, id.CredentialType, id.VerifiedIssuer, id.AgeOver18).Scan(
		&u.ID, &u.SubjectHash, &u.DisplayName, &u.CredentialFormat, &u.CredentialType,
		&u.VerifiedIssuer, &u.AgeOver18, &u.VerifiedAt, &u.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("upsert verified user: %w", err)
	}
	pks, err := s.listPasskeys(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	u.Passkeys = pks
	return &u, nil
}

func (s *Store) GetUserByID(ctx context.Context, id uuid.UUID) (*User, error) {
	var u User
	err := s.pool.QueryRow(ctx, `
		SELECT id, subject_hash, display_name, credential_format, credential_type, verified_issuer, age_over_18, verified_at, created_at
		FROM users WHERE id = $1
	`, id).Scan(
		&u.ID, &u.SubjectHash, &u.DisplayName, &u.CredentialFormat, &u.CredentialType,
		&u.VerifiedIssuer, &u.AgeOver18, &u.VerifiedAt, &u.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get user: %w", err)
	}
	pks, err := s.listPasskeys(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	u.Passkeys = pks
	return &u, nil
}

func (s *Store) GetUserByCredentialID(ctx context.Context, credentialID []byte) (*User, error) {
	var userID uuid.UUID
	err := s.pool.QueryRow(ctx, `SELECT user_id FROM passkeys WHERE credential_id = $1`, credentialID).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lookup passkey user: %w", err)
	}
	return s.GetUserByID(ctx, userID)
}

func (s *Store) listPasskeys(ctx context.Context, userID uuid.UUID) ([]PasskeyRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT credential_id, user_id, public_key, attestation_type, transports, aaguid,
		       sign_count, clone_warning, backup_eligible, backup_state, label, created_at, last_used_at
		FROM passkeys WHERE user_id = $1 ORDER BY created_at DESC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("list passkeys: %w", err)
	}
	defer rows.Close()

	var out []PasskeyRecord
	for rows.Next() {
		var r PasskeyRecord
		var signCount int64
		if err := rows.Scan(
			&r.CredentialID, &r.UserID, &r.PublicKey, &r.AttestationType, &r.Transports,
			&r.AAGUID, &signCount, &r.CloneWarning, &r.BackupEligible, &r.BackupState,
			&r.Label, &r.CreatedAt, &r.LastUsedAt,
		); err != nil {
			return nil, fmt.Errorf("scan passkey: %w", err)
		}
		r.SignCount = uint32(signCount)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SavePasskey(ctx context.Context, userID uuid.UUID, cred *webauthn.Credential, label string) error {
	if label == "" {
		label = "Passkey"
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO passkeys (
			credential_id, user_id, public_key, attestation_type, transports, aaguid,
			sign_count, clone_warning, backup_eligible, backup_state, label
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`,
		cred.ID, userID, cred.PublicKey, cred.AttestationType, transports, cred.Authenticator.AAGUID,
		int64(cred.Authenticator.SignCount), cred.Authenticator.CloneWarning,
		cred.Flags.BackupEligible, cred.Flags.BackupState, label,
	)
	if err != nil {
		return fmt.Errorf("save passkey: %w", err)
	}
	return nil
}

func (s *Store) UpdatePasskeyUsage(ctx context.Context, cred *webauthn.Credential) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE passkeys
		SET sign_count = $1, clone_warning = $2, backup_eligible = $3, backup_state = $4, last_used_at = NOW()
		WHERE credential_id = $5
	`,
		int64(cred.Authenticator.SignCount), cred.Authenticator.CloneWarning,
		cred.Flags.BackupEligible, cred.Flags.BackupState, cred.ID,
	)
	if err != nil {
		return fmt.Errorf("update passkey usage: %w", err)
	}
	return nil
}

func (s *Store) DeletePasskey(ctx context.Context, userID uuid.UUID, credentialID []byte) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM passkeys WHERE user_id = $1 AND credential_id = $2`, userID, credentialID)
	if err != nil {
		return fmt.Errorf("delete passkey: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RecordAudit(ctx context.Context, sessionID string, userID *uuid.UUID, preset, status string, policyPassed bool) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO verification_audit (session_id, user_id, preset, status, policy_passed)
		VALUES ($1, $2, $3, $4, $5)
	`, sessionID, userID, preset, status, policyPassed)
	if err != nil {
		return fmt.Errorf("record audit: %w", err)
	}
	return nil
}
