# OID4VP 1.0 + Passkey Verifier Stack (walt.id + Go + Flanger Postgres)

A standards-first Railway template for verifying personal digital identity wallets (**OID4VP 1.0 + DCQL**) and binding phishing-resistant **Passkeys (WebAuthn)** for day-to-day sign-in.

## Architecture

| Service | Image / Source | Network | Purpose |
|---|---|---|---|
| **app** | `services/app` (Go) | Public HTTPS | BFF, WebAuthn/Passkeys, embedded UI, strict wallet-only OID4VP reverse proxy |
| **verifier-api2** | `services/verifier-api2` (pinned `waltid/verifier-api2:1.3.3`) | Private only (`*.railway.internal`) | OID4VP 1.0 + DCQL verification engine |
| **Postgres** | `ghcr.io/housek/flanger-postgres:stable-18` | Private only | Postgres 18 + **Flanger** (page-cache trimmer) + **`pg_squeeze`** (online bloat compaction) |
| **Valkey** | `valkey/valkey:8.1-alpine` | Private only | Diskless ephemeral store for WebAuthn challenges (`GETDEL`), OID4VP flows, and sessions |

## Why This Design

- **Verifier-first:** Users bring their own personal wallet (EUDI Reference Wallet, Apple/Google Wallet, Lissi, Sphereon, etc.); high-trust credentials come from authorities (governments, universities, banks).
- **Verify once, sign in with Passkeys:** OID4VP handles high-assurance onboarding/step-up verification; WebAuthn Passkeys stored in Postgres handle fast daily sign-in without re-scanning an ID wallet.
- **Zero exposed verifier management surface:** `verifier-api2` has no public domain. The Go app reverse-proxies **only** `GET/POST /verification-session/{id}/request` and `POST /verification-session/{id}/response`. Management endpoints (`/create`, `/{id}/info`, `/{id}/pii`, `/vical/*`) stay private.
- **Data minimization & GDPR erasure:** Requests minimal claims via DCQL selective disclosure (`given_name`, `age_over_18`), persists only a salted HMAC-SHA256 subject hash, and immediately calls `DELETE /verification-session/{id}/pii` on `verifier-api2`.
- **Low Railway memory bills:** Postgres runs with **Flanger** + **`pg_squeeze`**, `verifier-api2` runs with G1 periodic GC heap uncommit flags, Valkey runs diskless with a 64 MiB cap, and the Go binary idles around ~15 MiB.

## Key Environment Variables (`app`)

| Variable | Description |
|---|---|
| `DATABASE_URL` | Wired to `${{Postgres.DATABASE_URL}}` |
| `VALKEY_URL` | Wired to Valkey private URL |
| `VERIFIER_INTERNAL_URL` | `http://${{verifier-api2.RAILWAY_PRIVATE_DOMAIN}}:7004` |
| `APP_PUBLIC_URL` | `https://${{RAILWAY_PUBLIC_DOMAIN}}` |
| `SUBJECT_HASH_SALT` | Random per-deploy secret (`${{secret(32)}}`) for pseudonymous subject hashing |
| `TRUSTED_ISSUERS` | Optional comma-separated allowlist of trusted issuer URIs/DIDs (set this in production!) |
| `DEFAULT_DCQL_PRESET` | `eudi-pid-sdjwt` (default), `eudi-pid-mdoc`, or `w3c-vc-demo` |

## Local Development

```bash
podman compose up --build
# Open http://localhost:8080
```

## Testing

```bash
cd services/app
go test -race ./...
```
