package cache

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
	"github.com/redis/go-redis/v9"
)

var ErrNotFound = errors.New("cache key not found")

type Cache struct {
	rdb *redis.Client
}

func New(ctx context.Context, valkeyURL string) (*Cache, error) {
	opts, err := redis.ParseURL(valkeyURL)
	if err != nil {
		return nil, fmt.Errorf("parse valkey url: %w", err)
	}
	opts.DialTimeout = 5 * time.Second
	opts.ReadTimeout = 3 * time.Second
	opts.WriteTimeout = 3 * time.Second

	rdb := redis.NewClient(opts)
	if err := rdb.Ping(ctx).Err(); err != nil {
		_ = rdb.Close()
		return nil, fmt.Errorf("ping valkey: %w", err)
	}
	return &Cache{rdb: rdb}, nil
}

func (c *Cache) Close() error { return c.rdb.Close() }

func (c *Cache) Ping(ctx context.Context) error { return c.rdb.Ping(ctx).Err() }

type OID4VPFlow struct {
	VerifierSessionID string    `json:"verifier_session_id"`
	AuthorizationURL  string    `json:"authorization_url"`
	Preset            string    `json:"preset"`
	CreatedAt         time.Time `json:"created_at"`
}

func (c *Cache) PutOID4VPFlow(ctx context.Context, flowID string, flow OID4VPFlow, ttl time.Duration) error {
	b, err := json.Marshal(flow)
	if err != nil {
		return err
	}
	return c.rdb.Set(ctx, "oid4vp:"+flowID, b, ttl).Err()
}

func (c *Cache) GetOID4VPFlow(ctx context.Context, flowID string) (OID4VPFlow, error) {
	b, err := c.rdb.Get(ctx, "oid4vp:"+flowID).Bytes()
	if errors.Is(err, redis.Nil) {
		return OID4VPFlow{}, ErrNotFound
	}
	if err != nil {
		return OID4VPFlow{}, err
	}
	var flow OID4VPFlow
	if err := json.Unmarshal(b, &flow); err != nil {
		return OID4VPFlow{}, err
	}
	return flow, nil
}

func (c *Cache) DeleteOID4VPFlow(ctx context.Context, flowID string) error {
	return c.rdb.Del(ctx, "oid4vp:"+flowID).Err()
}

// PutWebAuthnSession stores a short-lived WebAuthn challenge session.
func (c *Cache) PutWebAuthnSession(ctx context.Context, kind, token string, data *webauthn.SessionData, ttl time.Duration) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return c.rdb.Set(ctx, "webauthn:"+kind+":"+token, b, ttl).Err()
}

// ConsumeWebAuthnSession atomically reads and deletes a challenge to prevent replay.
func (c *Cache) ConsumeWebAuthnSession(ctx context.Context, kind, token string) (*webauthn.SessionData, error) {
	b, err := c.rdb.GetDel(ctx, "webauthn:"+kind+":"+token).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var data webauthn.SessionData
	if err := json.Unmarshal(b, &data); err != nil {
		return nil, err
	}
	return &data, nil
}

type UserSession struct {
	UserID    uuid.UUID `json:"user_id"`
	Method    string    `json:"method"` // "oid4vp" or "passkey"
	CreatedAt time.Time `json:"created_at"`
}

func (c *Cache) CreateUserSession(ctx context.Context, userID uuid.UUID, method string, ttl time.Duration) (string, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(UserSession{
		UserID:    userID,
		Method:    method,
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		return "", err
	}
	if err := c.rdb.Set(ctx, "sess:"+token, b, ttl).Err(); err != nil {
		return "", err
	}
	return token, nil
}

func (c *Cache) GetUserSession(ctx context.Context, token string) (UserSession, error) {
	b, err := c.rdb.Get(ctx, "sess:"+token).Bytes()
	if errors.Is(err, redis.Nil) {
		return UserSession{}, ErrNotFound
	}
	if err != nil {
		return UserSession{}, err
	}
	var sess UserSession
	if err := json.Unmarshal(b, &sess); err != nil {
		return UserSession{}, err
	}
	return sess, nil
}

func (c *Cache) DeleteUserSession(ctx context.Context, token string) error {
	return c.rdb.Del(ctx, "sess:"+token).Err()
}

func randomToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
