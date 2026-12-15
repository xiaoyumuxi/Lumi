package supervisor

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"time"

	"nexa-core/internal/appupdate"
)

const deltaPath = "/api/v1/app-update/delta"

// NSH uses native HTTP without a browser Origin. Don't give this file-writing
// endpoint the wildcard CORS policy of the legacy control API.
func localUpdateRequest(r *http.Request) bool {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !peer.Addr().IsLoopback() {
		return false
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil || (host != "127.0.0.1" && host != "::1" && host != "localhost") {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) != 0 && (len(origins) != 1 || origins[0] != "http://"+r.Host) {
		return false
	}
	sites := r.Header.Values("Sec-Fetch-Site")
	return len(sites) == 0 || (len(sites) == 1 && sites[0] == "same-origin")
}

func updateVersions(body io.Reader) (string, string, bool) {
	// Decode exact keys once each, rejecting duplicates, case aliases, unknown
	// fields (including paths and URLs), and trailing JSON.
	d := json.NewDecoder(body)
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return "", "", false
	}
	var from, to string
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return "", "", false
		}
		var value string
		if err := d.Decode(&value); err != nil || value == "" {
			return "", "", false
		}
		switch {
		case key == "fromVersion" && from == "":
			from = value
		case key == "toVersion" && to == "":
			to = value
		default:
			return "", "", false
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return "", "", false
	}
	_, err := d.Token()
	return from, to, err == io.EOF && from != "" && to != ""
}

func (s *Supervisor) handleAppDelta(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.mobile != nil || !localUpdateRequest(r) {
		writeErr(w, http.StatusForbidden, "local desktop only")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		writeErr(w, http.StatusUnsupportedMediaType, "expected application/json")
		return
	}
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
	from, to, ok := updateVersions(http.MaxBytesReader(w, r.Body, 512))
	if !ok || r.URL.RawQuery != "" {
		writeErr(w, http.StatusBadRequest, "invalid update request")
		return
	}
	_ = controller.SetReadDeadline(time.Time{})
	result, err := appupdate.Prepare(r.Context(), from, to)
	switch {
	case errors.Is(err, appupdate.ErrVersion):
		writeErr(w, http.StatusBadRequest, "invalid update versions")
	case errors.Is(err, appupdate.ErrBusy):
		writeErr(w, http.StatusConflict, "update in progress")
	case err != nil:
		// Never expose local paths, file contents, or signed download URLs.
		writeErr(w, http.StatusUnprocessableEntity, "增量更新不可用，请下载完整安装包")
	default:
		writeJSON(w, http.StatusOK, result)
	}
}
