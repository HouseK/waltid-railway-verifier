package verifier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Preset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Format      string `json:"format"`
	DCQLQuery   any    `json:"-"`
}

func Presets() []Preset {
	return []Preset{
		{
			ID:          "eudi-pid-sdjwt",
			Name:        "EUDI PID (SD-JWT VC)",
			Description: "OID4VP 1.0 + DCQL selective disclosure: requests only given_name and age_over_18.",
			Format:      "dc+sd-jwt",
			DCQLQuery: map[string]any{
				"credentials": []map[string]any{
					{
						"id":     "pid_sdjwt",
						"format": "dc+sd-jwt",
						"meta": map[string]any{
							"vct_values": []string{
								"urn:eudi:pid:1",
								"urn:eu.europa.ec.eudi:pid:1",
							},
						},
						"claims": []map[string]any{
							{"path": []string{"given_name"}},
							{"path": []string{"age_over_18"}},
						},
					},
				},
			},
		},
		{
			ID:          "eudi-pid-mdoc",
			Name:        "EUDI PID (ISO 18013-5 mDoc)",
			Description: "OID4VP 1.0 + DCQL mDoc presentation requesting given_name and age_over_18.",
			Format:      "mso_mdoc",
			DCQLQuery: map[string]any{
				"credentials": []map[string]any{
					{
						"id":     "pid_mdoc",
						"format": "mso_mdoc",
						"meta": map[string]any{
							"doctype_value": "eu.europa.ec.eudi.pid.1",
						},
						"claims": []map[string]any{
							{"path": []string{"eu.europa.ec.eudi.pid.1", "given_name"}},
							{"path": []string{"eu.europa.ec.eudi.pid.1", "age_over_18"}},
						},
					},
				},
			},
		},
		{
			ID:          "w3c-vc-demo",
			Name:        "W3C Verifiable Credential (Demo / Sandbox)",
			Description: "Requests a standard W3C jwt_vc_json credential (compatible with walt.id public sandbox wallets).",
			Format:      "jwt_vc_json",
			DCQLQuery: map[string]any{
				"credentials": []map[string]any{
					{
						"id":     "w3c_vc",
						"format": "jwt_vc_json",
						"meta": map[string]any{
							"type_values": [][]string{
								{"VerifiableCredential"},
							},
						},
					},
				},
			},
		},
	}
}

func LookupPreset(id string) (Preset, bool) {
	for _, p := range Presets() {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

type Client struct {
	baseURL        string
	httpClient     *http.Client
	subjectSalt    string
	trustedIssuers map[string]struct{}
}

func NewClient(baseURL, subjectSalt string, trustedIssuers []string) *Client {
	ti := make(map[string]struct{}, len(trustedIssuers))
	for _, iss := range trustedIssuers {
		ti[strings.TrimSpace(iss)] = struct{}{}
	}
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
		subjectSalt:    subjectSalt,
		trustedIssuers: ti,
	}
}

type CreateSessionResponse struct {
	SessionID                       string `json:"sessionId"`
	BootstrapAuthorizationRequestURL string `json:"bootstrapAuthorizationRequestUrl"`
	FullAuthorizationRequestURL     string `json:"fullAuthorizationRequestUrl"`
}

func (r CreateSessionResponse) AuthorizationURL() string {
	if r.BootstrapAuthorizationRequestURL != "" {
		return r.BootstrapAuthorizationRequestURL
	}
	return r.FullAuthorizationRequestURL
}

func (c *Client) CreateSession(ctx context.Context, preset Preset, flowType string) (CreateSessionResponse, error) {
	if flowType == "" {
		flowType = "cross_device"
	}
	payload := map[string]any{
		"flow_type": flowType,
		"core_flow": map[string]any{
			"dcql_query": preset.DCQLQuery,
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return CreateSessionResponse{}, fmt.Errorf("marshal create session: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/verification-session/create", bytes.NewReader(body))
	if err != nil {
		return CreateSessionResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return CreateSessionResponse{}, fmt.Errorf("call verifier create: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return CreateSessionResponse{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CreateSessionResponse{}, fmt.Errorf("verifier create returned %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var out CreateSessionResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return CreateSessionResponse{}, fmt.Errorf("decode verifier create response: %w", err)
	}
	if out.SessionID == "" || out.AuthorizationURL() == "" {
		return CreateSessionResponse{}, fmt.Errorf("verifier create response missing sessionId or authorization url")
	}
	return out, nil
}

type SessionInfo struct {
	ID                   string                        `json:"id"`
	Status               string                        `json:"status"`
	StatusReason         string                        `json:"statusReason,omitempty"`
	PolicyResults        json.RawMessage               `json:"policy_results,omitempty"`
	PresentedCredentials map[string][]json.RawMessage  `json:"presented_credentials,omitempty"`
}

func (c *Client) GetSessionInfo(ctx context.Context, sessionID string) (SessionInfo, error) {
	u := c.baseURL + "/verification-session/" + url.PathEscape(sessionID) + "/info"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return SessionInfo{}, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return SessionInfo{}, fmt.Errorf("call verifier info: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return SessionInfo{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SessionInfo{}, fmt.Errorf("verifier info returned %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var out SessionInfo
	if err := json.Unmarshal(respBody, &out); err != nil {
		return SessionInfo{}, fmt.Errorf("decode verifier info: %w", err)
	}
	return out, nil
}

// PurgePII invokes verifier-api2's GDPR erasure endpoint so raw credential payloads
// do not linger in verifier memory after we extract our pseudonymous binding.
func (c *Client) PurgePII(ctx context.Context, sessionID string) error {
	u := c.baseURL + "/verification-session/" + url.PathEscape(sessionID) + "/pii"
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("purge pii returned %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) Ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/transaction-data-profiles", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("verifier unhealthy: status %d", resp.StatusCode)
	}
	return nil
}

type ExtractedClaims struct {
	SubjectHash      string
	DisplayName      string
	CredentialFormat string
	CredentialType   string
	Issuer           string
	AgeOver18        *bool
}

// ExtractMinimizedClaims validates that the session succeeded, enforces the optional
// TRUSTED_ISSUERS allowlist, and derives a salted pseudonymous subject hash so raw
// government IDs are never persisted.
func (c *Client) ExtractMinimizedClaims(info SessionInfo, fallbackFormat string) (ExtractedClaims, error) {
	if info.Status != "SUCCESSFUL" {
		return ExtractedClaims{}, fmt.Errorf("session status is %q, not SUCCESSFUL", info.Status)
	}
	if err := checkPolicyResults(info.PolicyResults); err != nil {
		return ExtractedClaims{}, err
	}

	var firstCred map[string]any
	for _, list := range info.PresentedCredentials {
		if len(list) == 0 {
			continue
		}
		if err := json.Unmarshal(list[0], &firstCred); err == nil && firstCred != nil {
			break
		}
	}
	if firstCred == nil {
		return ExtractedClaims{}, fmt.Errorf("no presented credentials in successful session")
	}

	claims := flattenCredentialClaims(firstCred)

	issuer := firstString(claims, "iss", "issuer")
	if issuer == "" {
		issuer = "unknown-issuer"
	}
	if len(c.trustedIssuers) > 0 {
		if _, ok := c.trustedIssuers[issuer]; !ok {
			return ExtractedClaims{}, fmt.Errorf("issuer %q is not in TRUSTED_ISSUERS allowlist", issuer)
		}
	}

	rawSubject := firstString(claims, "sub", "id", "personal_administrative_number")
	if rawSubject == "" {
		// Fall back to issuer + given_name + family_name or session ID if credential is unlinkable.
		rawSubject = strings.Join([]string{
			issuer,
			firstString(claims, "given_name", "name"),
			firstString(claims, "family_name"),
		}, "|")
		if strings.Trim(rawSubject, "|") == issuer {
			rawSubject = issuer + "|anon|" + info.ID
		}
	}

	displayName := firstString(claims, "given_name", "name", "preferred_username")
	if displayName == "" {
		displayName = "Verified Holder"
	}

	credType := firstString(claims, "vct", "docType", "type")
	if credType == "" {
		credType = "VerifiableCredential"
	}

	format := firstString(firstCred, "format")
	if format == "" {
		format = fallbackFormat
	}

	var ageOver18 *bool
	if v, ok := claims["age_over_18"].(bool); ok {
		ageOver18 = &v
	}

	return ExtractedClaims{
		SubjectHash:      c.deriveSubjectHash(issuer, rawSubject),
		DisplayName:      displayName,
		CredentialFormat: format,
		CredentialType:   credType,
		Issuer:           issuer,
		AgeOver18:        ageOver18,
	}, nil
}

func (c *Client) deriveSubjectHash(issuer, subject string) string {
	mac := hmac.New(sha256.New, []byte(c.subjectSalt))
	mac.Write([]byte(issuer))
	mac.Write([]byte{0})
	mac.Write([]byte(subject))
	return hex.EncodeToString(mac.Sum(nil))
}

func flattenCredentialClaims(doc map[string]any) map[string]any {
	out := make(map[string]any)
	var walk func(m map[string]any)
	walk = func(m map[string]any) {
		for k, v := range m {
			switch typed := v.(type) {
			case map[string]any:
				if k == "credentialSubject" || k == "vc" || k == "disclosures" || k == "claims" || k == "credentialData" || k == "eu.europa.ec.eudi.pid.1" {
					walk(typed)
				}
				if k == "issuer" {
					if id, ok := typed["id"].(string); ok && id != "" {
						out["issuer"] = id
					}
				}
			case []any:
				if k == "type" && len(typed) > 0 {
					if s, ok := typed[len(typed)-1].(string); ok {
						out["type"] = s
					}
				}
			default:
				if _, exists := out[k]; !exists {
					out[k] = typed
				}
			}
		}
	}
	walk(doc)
	return out
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// checkPolicyResults provides defense-in-depth by inspecting verifier-api2's
// policy_results tree and rejecting if any policy explicitly reported success=false.
func checkPolicyResults(raw json.RawMessage) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var tree any
	if err := json.Unmarshal(raw, &tree); err != nil {
		return fmt.Errorf("invalid policy_results json: %w", err)
	}
	var inspect func(v any) error
	inspect = func(v any) error {
		switch node := v.(type) {
		case map[string]any:
			if okVal, exists := node["success"]; exists {
				if b, isBool := okVal.(bool); isBool && !b {
					name, _ := node["policy"].(string)
					if name == "" {
						name, _ = node["policyName"].(string)
					}
					if name == "" {
						name = "unknown"
					}
					return fmt.Errorf("verification policy %q failed", name)
				}
			}
			for _, child := range node {
				if err := inspect(child); err != nil {
					return err
				}
			}
		case []any:
			for _, item := range node {
				if err := inspect(item); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return inspect(tree)
}
