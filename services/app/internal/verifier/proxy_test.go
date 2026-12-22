package verifier

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWalletProxyAllowlist(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream-Path", r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	proxy, err := NewWalletProxy(upstream.URL)
	if err != nil {
		t.Fatalf("NewWalletProxy: %v", err)
	}

	tests := []struct {
		name   string
		method string
		path   string
		want   int
	}{
		{"allow GET request", http.MethodGet, "/verification-session/abc12345-6789-0def/request", http.StatusOK},
		{"allow POST request", http.MethodPost, "/verification-session/abc12345-6789-0def/request", http.StatusOK},
		{"allow POST response", http.MethodPost, "/verification-session/abc12345-6789-0def/response", http.StatusOK},
		{"block GET response", http.MethodGet, "/verification-session/abc12345-6789-0def/response", http.StatusMethodNotAllowed},
		{"block create", http.MethodPost, "/verification-session/create", http.StatusNotFound},
		{"block info", http.MethodGet, "/verification-session/abc12345-6789-0def/info", http.StatusNotFound},
		{"block events", http.MethodGet, "/verification-session/abc12345-6789-0def/events", http.StatusNotFound},
		{"block pii delete", http.MethodDelete, "/verification-session/abc12345-6789-0def/pii", http.StatusNotFound},
		{"block vical", http.MethodPost, "/vical/fetch", http.StatusNotFound},
		{"block traversal", http.MethodGet, "/verification-session/abc12345/../create/request", http.StatusNotFound},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			rec := httptest.NewRecorder()
			proxy.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("%s %s: got %d, want %d", tc.method, tc.path, rec.Code, tc.want)
			}
		})
	}
}
