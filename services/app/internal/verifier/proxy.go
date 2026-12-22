package verifier

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
)

// Allowlist ONLY the wallet-facing OID4VP 1.0 endpoints:
//   - GET/POST /verification-session/{sessionId}/request
//   - POST     /verification-session/{sessionId}/response
// Management routes (/create, /{id}/info, /{id}/events, /{id}/pii, /vical/*) stay
// strictly unreachable from the public internet.
var walletPathPattern = regexp.MustCompile(`^/verification-session/([A-Za-z0-9_-]{8,128})/(request|response)$`)

func NewWalletProxy(verifierInternalURL string) (http.Handler, error) {
	target, err := url.Parse(verifierInternalURL)
	if err != nil {
		return nil, fmt.Errorf("parse verifier internal url: %w", err)
	}
	rp := httputil.NewSingleHostReverseProxy(target)
	origDirector := rp.Director
	rp.Director = func(req *http.Request) {
		origDirector(req)
		req.Host = target.Host
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject raw path tricks (e.g. encoded slashes or traversal).
		if strings.Contains(r.URL.RawPath, "%") || strings.Contains(r.URL.Path, "..") {
			http.NotFound(w, r)
			return
		}
		m := walletPathPattern.FindStringSubmatch(r.URL.Path)
		if m == nil {
			http.NotFound(w, r)
			return
		}
		action := m[2]
		switch action {
		case "request":
			if r.Method != http.MethodGet && r.Method != http.MethodPost {
				w.Header().Set("Allow", "GET, POST")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
		case "response":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
		default:
			http.NotFound(w, r)
			return
		}
		rp.ServeHTTP(w, r)
	}), nil
}
