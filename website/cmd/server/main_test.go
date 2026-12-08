package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func TestHandler(t *testing.T) {
	fsys := fstest.MapFS{
		"index.html":              {Data: []byte("index")},
		"generate.html":           {Data: []byte("generate")},
		"js/worker.js":            {Data: []byte("worker")},
		"wasm/jwkset.0123ab.wasm": {Data: []byte("wasm")},
	}
	h := handler{fsys: fsys}

	testCases := map[string]struct {
		method    string
		target    string
		wantCode  int
		wantBody  string
		wantCache string
	}{
		"Index":       {target: "/", wantCode: http.StatusOK, wantBody: "index", wantCache: cacheOther},
		"Page":        {target: "/generate", wantCode: http.StatusOK, wantBody: "generate", wantCache: cacheOther},
		"PageSlash":   {target: "/generate/", wantCode: http.StatusOK, wantBody: "generate", wantCache: cacheOther},
		"Script":      {target: "/js/worker.js", wantCode: http.StatusOK, wantBody: "worker", wantCache: cacheOther},
		"WASM":        {target: "/wasm/jwkset.0123ab.wasm", wantCode: http.StatusOK, wantBody: "wasm", wantCache: cacheHashed},
		"Head":        {method: http.MethodHead, target: "/", wantCode: http.StatusOK, wantCache: cacheOther},
		"Missing":     {target: "/missing", wantCode: http.StatusNotFound, wantCache: "no-store"},
		"MissingWASM": {target: "/wasm/jwkset.old.wasm", wantCode: http.StatusNotFound, wantCache: "no-store"},
		"Directory":   {target: "/js/", wantCode: http.StatusNotFound, wantCache: "no-store"},
		"Traversal":   {target: "/../generate", wantCode: http.StatusBadRequest},
		"IndexFile":   {target: "/index.html", wantCode: http.StatusMovedPermanently, wantCache: cacheOther},
		"Post":        {method: http.MethodPost, target: "/", wantCode: http.StatusMethodNotAllowed},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			method := tc.method
			if method == "" {
				method = http.MethodGet
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(method, tc.target, nil))
			if w.Code != tc.wantCode {
				t.Fatalf("Expected status %d, got %d.", tc.wantCode, w.Code)
			}
			if tc.wantBody != "" && w.Body.String() != tc.wantBody {
				t.Fatalf("Expected body %q, got %q.", tc.wantBody, w.Body.String())
			}
			if got := w.Header().Get("Cache-Control"); got != tc.wantCache {
				t.Fatalf("Expected Cache-Control %q, got %q.", tc.wantCache, got)
			}
		})
	}
}
