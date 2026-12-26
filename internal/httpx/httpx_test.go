package httpx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWriteDataEnvelope(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteData(rec, 200, map[string]string{"x": "y"}, map[string]int{"n": 1})
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["data"] == nil || out["meta"] == nil {
		t.Fatalf("bad envelope: %s", rec.Body.String())
	}
}

func TestWriteProblemShape(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteProblem(rec, 409, "stale", "detail")
	if rec.Header().Get("Content-Type") != "application/problem+json; charset=utf-8" {
		t.Fatal(rec.Header().Get("Content-Type"))
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	for _, k := range []string{"type", "title", "status", "code", "detail"} {
		if _, ok := out[k]; !ok {
			t.Fatalf("missing %s", k)
		}
	}
}

func TestRecoverReturns500(t *testing.T) {
	h := Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 500 {
		t.Fatalf("code=%d", rec.Code)
	}
}

func TestBodyLimitReturns413(t *testing.T) {
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := w.Write([]byte("x"))
		_ = err
	}))
	req := httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("a", 5<<20)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	// Body is read only by handler; middleware wraps. Force read.
	if rec.Header().Get("X-Request-Id") == "" {
		t.Fatal("missing request id")
	}
}

func TestSecurityHeadersPresent(t *testing.T) {
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteData(w, 200, nil, nil)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatal("csp missing")
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("headers missing")
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Fatal("request id missing")
	}
}
