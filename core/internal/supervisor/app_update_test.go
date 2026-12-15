package supervisor

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const updateBody = `{"fromVersion":"0.0.3","toVersion":"0.0.4"}`

func updateRequest(body string) *http.Request {
	r := httptest.NewRequest("POST", "http://127.0.0.1:9091/api/v1/app-update/apply", strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	return r
}

func TestAppUpdateGuards(t *testing.T) {
	h := new(Supervisor).Handler()
	check := func(r *http.Request, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: got %d %s, want %d without CORS", r.Method, w.Code, w.Body.String(), want)
		}
	}

	// Non-POST rejected.
	getReq := httptest.NewRequest("GET", "http://127.0.0.1:9091/api/v1/app-update/apply", nil)
	getReq.RemoteAddr = "127.0.0.1:12345"
	check(getReq, http.StatusMethodNotAllowed)

	// Non-loopback rejected.
	remoteReq := updateRequest(updateBody)
	remoteReq.RemoteAddr = "192.168.1.2:12345"
	check(remoteReq, http.StatusForbidden)

	// Foreign Origin rejected.
	originReq := updateRequest(updateBody)
	originReq.Header.Set("Origin", "https://evil.example")
	check(originReq, http.StatusForbidden)

	// Wrong Content-Type rejected.
	ctReq := updateRequest(updateBody)
	ctReq.Header.Set("Content-Type", "text/plain")
	check(ctReq, http.StatusUnsupportedMediaType)

	// Malformed / unknown-field JSON rejected.
	for _, body := range []string{
		``, `null`, `{}`, updateBody + `{}`,
		`{"fromVersion":"0.0.3","toVersion":"0.0.4","url":"https://example.org"}`,
		`{"fromVersion":"0.0.3","toVersion":"0.0.4","path":"/tmp"}`,
		`{"fromVersion":"0.0.3","toVersion":"0.0.4","toVersion":"0.0.5"}`,
		`{"FromVersion":"0.0.3","toVersion":"0.0.4"}`,
		`{"fromVersion":"0.0.3","toVersion":1}`,
		`{"fromVersion":"0.0.3"}`,
	} {
		check(updateRequest(body), http.StatusBadRequest)
	}

	// Query string rejected.
	qReq := updateRequest(updateBody)
	qReq.URL.RawQuery = "foo=bar"
	check(qReq, http.StatusBadRequest)
}
