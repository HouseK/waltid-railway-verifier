package verifier

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientLifecycleAndMinimizedClaims(t *testing.T) {
	piiPurged := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/verification-session/create":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sessionId":                       "sess-12345678",
				"bootstrapAuthorizationRequestUrl": "openid4vp://authorize?client_id=test&request_uri=https://example.com/verification-session/sess-12345678/request",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/verification-session/sess-12345678/info":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":     "sess-12345678",
				"status": "SUCCESSFUL",
				"presented_credentials": map[string]any{
					"pid_sdjwt": []any{
						map[string]any{
							"format": "dc+sd-jwt",
							"vct":    "urn:eudi:pid:1",
							"iss":    "https://pid.example.gov",
							"sub":    "national-id-9999",
							"claims": map[string]any{
								"given_name":  "Ada",
								"age_over_18": true,
							},
						},
					},
				},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/verification-session/sess-12345678/pii":
			piiPurged = true
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	client := NewClient(upstream.URL, "test-salt", []string{"https://pid.example.gov"})
	preset, ok := LookupPreset("eudi-pid-sdjwt")
	if !ok {
		t.Fatal("preset not found")
	}

	created, err := client.CreateSession(context.Background(), preset, "cross_device")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if created.SessionID != "sess-12345678" {
		t.Fatalf("unexpected session id: %s", created.SessionID)
	}

	info, err := client.GetSessionInfo(context.Background(), created.SessionID)
	if err != nil {
		t.Fatalf("GetSessionInfo: %v", err)
	}

	claims, err := client.ExtractMinimizedClaims(info, preset.Format)
	if err != nil {
		t.Fatalf("ExtractMinimizedClaims: %v", err)
	}
	if claims.DisplayName != "Ada" || claims.Issuer != "https://pid.example.gov" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if claims.AgeOver18 == nil || !*claims.AgeOver18 {
		t.Fatalf("expected age_over_18=true, got %v", claims.AgeOver18)
	}
	if claims.SubjectHash == "" || claims.SubjectHash == "national-id-9999" {
		t.Fatalf("subject must be salted hash, got %q", claims.SubjectHash)
	}

	if err := client.PurgePII(context.Background(), created.SessionID); err != nil {
		t.Fatalf("PurgePII: %v", err)
	}
	if !piiPurged {
		t.Fatal("expected PII purge endpoint to be called")
	}

	// Untrusted issuer must be rejected.
	strictClient := NewClient(upstream.URL, "test-salt", []string{"https://other.gov"})
	if _, err := strictClient.ExtractMinimizedClaims(info, preset.Format); err == nil {
		t.Fatal("expected untrusted issuer to be rejected")
	}

	// Failed policy inside policy_results must be rejected even if status says SUCCESSFUL.
	badPolicyInfo := info
	badPolicyInfo.PolicyResults = json.RawMessage(`{"pid_sdjwt":{"policyName":"SignaturePolicy","success":false}}`)
	if _, err := client.ExtractMinimizedClaims(badPolicyInfo, preset.Format); err == nil {
		t.Fatal("expected failed policy_results to be rejected")
	}
}
