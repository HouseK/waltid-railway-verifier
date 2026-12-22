package config

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

type Config struct {
	Port                string
	PublicURL           string
	RPID                string
	RPDisplayName       string
	RPOrigins           []string
	DatabaseURL         string
	ValkeyURL           string
	VerifierInternalURL string
	CookieSecure        bool
	SubjectSalt         string
	TrustedIssuers      []string
	DefaultPreset       string
}

func Load() (Config, error) {
	port := envOr("PORT", "8080")

	publicURL := strings.TrimRight(os.Getenv("APP_PUBLIC_URL"), "/")
	if publicURL == "" {
		if domain := strings.TrimSpace(os.Getenv("RAILWAY_PUBLIC_DOMAIN")); domain != "" {
			publicURL = "https://" + domain
		} else {
			publicURL = "http://localhost:" + port
		}
	}

	parsed, err := url.Parse(publicURL)
	if err != nil || parsed.Host == "" {
		return Config{}, fmt.Errorf("invalid APP_PUBLIC_URL %q: %w", publicURL, err)
	}

	rpID := strings.TrimSpace(os.Getenv("RP_ID"))
	if rpID == "" {
		rpID = parsed.Hostname()
	}

	cookieSecure := parsed.Scheme == "https"
	if v := strings.TrimSpace(os.Getenv("COOKIE_SECURE")); v != "" {
		cookieSecure = strings.EqualFold(v, "true") || v == "1"
	}

	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL == "" {
		return Config{}, fmt.Errorf("DATABASE_URL is required")
	}

	valkeyURL := strings.TrimSpace(os.Getenv("VALKEY_URL"))
	if valkeyURL == "" {
		valkeyURL = strings.TrimSpace(os.Getenv("REDIS_URL"))
	}
	if valkeyURL == "" {
		return Config{}, fmt.Errorf("VALKEY_URL (or REDIS_URL) is required")
	}

	verifierURL := strings.TrimRight(envOr("VERIFIER_INTERNAL_URL", "http://verifier-api2.railway.internal:7004"), "/")

	// SubjectSalt prevents cross-deployment correlation of pseudonymous subject hashes.
	salt := strings.TrimSpace(os.Getenv("SUBJECT_HASH_SALT"))
	if salt == "" {
		salt = rpID
	}

	var trustedIssuers []string
	if raw := strings.TrimSpace(os.Getenv("TRUSTED_ISSUERS")); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(item); s != "" {
				trustedIssuers = append(trustedIssuers, s)
			}
		}
	}

	return Config{
		Port:                port,
		PublicURL:           publicURL,
		RPID:                rpID,
		RPDisplayName:       envOr("RP_DISPLAY_NAME", "OID4VP + Passkey Verifier"),
		RPOrigins:           []string{publicURL},
		DatabaseURL:         dbURL,
		ValkeyURL:           valkeyURL,
		VerifierInternalURL: verifierURL,
		CookieSecure:        cookieSecure,
		SubjectSalt:         salt,
		TrustedIssuers:      trustedIssuers,
		DefaultPreset:       envOr("DEFAULT_DCQL_PRESET", "eudi-pid-sdjwt"),
	}, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
