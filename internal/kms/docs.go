package kms

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"

	"xipher.org/xipher"
)

// docsAssets serves the embedded RapiDoc bundle used by /docs.
var docsAssets = func() http.Handler {
	sub, err := fs.Sub(docsAssetsFS, "web/rapidoc")
	if err != nil {
		panic(fmt.Sprintf("kms: embedded API docs assets: %v", err))
	}
	return http.FileServer(http.FS(sub))
}()

// docsAssetsHandler mounts the bundle under /docs, so the route can be
// registered on the same pattern as the page.
var docsAssetsHandler = http.StripPrefix("/docs", docsAssets)

// apiCatalog is the RFC 9727 linkset for the running deployment. Hrefs are
// relative so the document resolves against whatever host serves it, which
// avoids having to know the public origin behind a proxy.
var apiCatalog = map[string]any{
	"linkset": []any{
		map[string]any{
			"item": []any{
				map[string]any{
					"href":  "/openapi.json",
					"rel":   "service-desc",
					"type":  "application/openapi+json",
					"title": "XKMS OpenAPI 3.1 contract",
				},
				map[string]any{
					"href":  "/docs",
					"rel":   "service-doc",
					"type":  "text/html",
					"title": "XKMS API reference",
				},
			},
		},
	},
}

// buildOpenAPISpec stamps the running binary version into the embedded
// contract so /docs and /openapi.json always describe the deployed build.
func buildOpenAPISpec() ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(openapiSpec, &doc); err != nil {
		return nil, fmt.Errorf("parsing embedded openapi contract: %w", err)
	}
	info, _ := doc["info"].(map[string]any)
	if info == nil {
		info = map[string]any{}
		doc["info"] = info
	}
	version := xipher.Info.Version
	if version == "" {
		version = "dev"
	}
	info["version"] = version
	return json.MarshalIndent(doc, "", "  ")
}

// handleOpenAPI serves the version-stamped OpenAPI contract. It is public and
// cross-origin readable so browser tooling can load it from any origin.
func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Cache-Control", "no-cache")
	w.Write(s.openapi) //nolint:errcheck
}

// handleDocs serves the minimal RapiDoc reference page. It sets its own CSP
// (the global default forbids scripts); the initializer is external, so no
// inline script or nonce is needed.
func (s *Server) handleDocs(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy",
		"default-src 'none'; "+
			"script-src 'self'; "+
			"style-src 'self' 'unsafe-inline'; "+
			"img-src 'self' data:; "+
			"font-src 'self' data:; "+
			"connect-src 'self'; "+
			"base-uri 'none'; "+
			"frame-ancestors 'none'; "+
			"form-action 'none'")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-cache")
	w.Write(docsPage) //nolint:errcheck
}

// handleDocsAsset serves the embedded RapiDoc bundle and license files.
func (s *Server) handleDocsAsset(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=3600")
	docsAssetsHandler.ServeHTTP(w, r)
}

// handleAPICatalog serves this deployment's RFC 9727 linkset.
func (s *Server) handleAPICatalog(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Content-Type", "application/linkset+json")
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, http.StatusOK, apiCatalog)
}
