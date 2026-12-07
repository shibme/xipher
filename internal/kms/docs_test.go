package kms

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xipher.org/xipher"
)

type openAPIDoc struct {
	Info struct {
		Version string `json:"version"`
	} `json:"info"`
	Paths map[string]map[string]json.RawMessage `json:"paths"`
}

func testDocsServer(t *testing.T) *Server {
	t.Helper()
	spec, err := buildOpenAPISpec()
	if err != nil {
		t.Fatalf("building openapi spec: %v", err)
	}
	return &Server{
		cfg:     &Config{PubKeyPath: defaultPubKeyPath},
		openapi: spec,
	}
}

// TestOpenAPIContractMatchesRoutes enforces the repository invariant that the
// embedded contract lists exactly the routes the server registers, minus a
// small set of operational routes that are intentionally not public API.
func TestOpenAPIContractMatchesRoutes(t *testing.T) {
	var doc openAPIDoc
	if err := json.Unmarshal(openapiSpec, &doc); err != nil {
		t.Fatalf("parsing embedded contract: %v", err)
	}

	s := &Server{cfg: &Config{PubKeyPath: defaultPubKeyPath}}
	registered := make(map[string]bool)
	for _, rt := range s.routeTable() {
		registered[rt.method+" "+rt.pattern] = true
	}

	documented := make(map[string]bool)
	for path, ops := range doc.Paths {
		for method := range ops {
			documented[strings.ToUpper(method)+" "+path] = true
		}
	}

	for pattern := range documented {
		if !registered[pattern] {
			t.Errorf("contract documents %q but XKMS does not serve it", pattern)
		}
	}

	// Routes that exist for operation or legacy reasons but are not public API.
	undocumented := []string{
		"GET /{$}",
		"GET /favicon.svg",
		"GET /favicon.ico",
		"OPTIONS /xpk/",
	}
	for _, pattern := range undocumented {
		if !registered[pattern] {
			t.Errorf("expected internal route %q to be registered", pattern)
		}
		if documented[pattern] {
			t.Errorf("internal route %q should not be in the public contract", pattern)
		}
		delete(registered, pattern)
	}

	for pattern := range registered {
		if !documented[pattern] {
			t.Errorf("route %q is served but missing from the OpenAPI contract", pattern)
		}
	}
}

func TestDocsRoutes(t *testing.T) {
	s := testDocsServer(t)
	mux := s.routes()
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec
	}

	t.Run("openapi.json", func(t *testing.T) {
		rec := get("/openapi.json")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Errorf("ACAO = %q, want *", got)
		}
		var doc openAPIDoc
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("bad json: %v", err)
		}
		want := xipher.Info.Version
		if want == "" {
			want = "dev"
		}
		if doc.Info.Version != want {
			t.Errorf("info.version = %q, want %q", doc.Info.Version, want)
		}
		if len(doc.Paths) == 0 {
			t.Error("contract has no paths")
		}
	})

	t.Run("docs page", func(t *testing.T) {
		rec := get("/docs")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
			t.Errorf("Content-Type = %q", got)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "script-src 'unsafe-inline'") {
			t.Errorf("unexpected CSP: %q", csp)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `spec-url="/openapi.json"`) {
			t.Error("page does not point RapiDoc at /openapi.json")
		}
		for _, remote := range []string{`src="http`, `href="http`} {
			if strings.Contains(body, remote) {
				t.Errorf("page loads a remote resource (%q)", remote)
			}
		}
	})

	t.Run("docs assets", func(t *testing.T) {
		rec := get("/docs/rapidoc-min.js")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if rec.Body.Len() < 10000 {
			t.Fatalf("asset looks empty (%d bytes)", rec.Body.Len())
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
			t.Errorf("Content-Type = %q", ct)
		}

		// The asset handler itself must not reach outside the embedded dir.
		rec = httptest.NewRecorder()
		docsAssetsHandler.ServeHTTP(rec, httptest.NewRequest("GET", "/docs/../go.mod", nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("traversal status = %d, want 404", rec.Code)
		}
	})

	t.Run("api catalog", func(t *testing.T) {
		rec := get("/.well-known/api-catalog")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/linkset+json" {
			t.Errorf("Content-Type = %q", ct)
		}
		body := rec.Body.String()
		for _, want := range []string{`"/openapi.json"`, `"service-desc"`, `"/docs"`, `"service-doc"`} {
			if !strings.Contains(body, want) {
				t.Errorf("catalog missing %s: %s", want, body)
			}
		}
	})
}
