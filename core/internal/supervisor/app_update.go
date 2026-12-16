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

const applyUpdatePath = "/api/v1/app-update/apply"

// UpdateExitCh closes when an in-place update has been staged and the daemon
// should exit cleanly with appupdate.RestartExitCode so the launcher restarts.
func (s *Supervisor) UpdateExitCh() <-chan struct{} {
	return s.updateExitCh
}

func (s *Supervisor) requestUpdateExit() {
	if s.updateExitCh == nil {
		return
	}
	s.updateExitOnce.Do(func() { close(s.updateExitCh) })
}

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

func parseUpdateRequest(body io.Reader) (string, string, bool) {
	// Decode exact keys once each, rejecting duplicates, case aliases, unknown
	// fields (including paths and URLs), and trailing JSON.
	d := json.NewDecoder(body)
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return "", "", false
	}
	var from, to string
	var sawFrom, sawTo bool
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return "", "", false
		}
		var value string
		if err := d.Decode(&value); err != nil {
			return "", "", false
		}
		switch {
		case key == "fromVersion" && !sawFrom:
			sawFrom = true
			from = value
		case key == "toVersion" && !sawTo && value != "":
			sawTo = true
			to = value
		default:
			return "", "", false
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return "", "", false
	}
	_, err := d.Token()
	return from, to, err == io.EOF && sawTo && to != ""
}

func (s *Supervisor) handleAppUpdate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !localUpdateRequest(r) {
		writeErr(w, http.StatusForbidden, "local only")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
		writeErr(w, http.StatusUnsupportedMediaType, "expected application/json")
		return
	}
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
	from, to, ok := parseUpdateRequest(http.MaxBytesReader(w, r.Body, 512))
	if !ok || r.URL.RawQuery != "" {
		writeErr(w, http.StatusBadRequest, "invalid update request")
		return
	}
	_ = controller.SetReadDeadline(time.Time{})
	var result appupdate.Result
	if s.mobile != nil {
		// Android stages a verified APK; the UI then hands it to the system installer.
		s.mu.Lock()
		installed, staged := s.mobile.installedAPK, s.mobile.stagedAPK
		s.mu.Unlock()
		if installed == "" || staged == "" {
			err = appupdate.ErrUnsupported
		} else {
			result, err = appupdate.StageAndroid(r.Context(), installed, staged, from, to)
		}
	} else {
		result, err = appupdate.Apply(r.Context(), from, to)
	}
	switch {
	case errors.Is(err, appupdate.ErrVersion):
		writeErr(w, http.StatusBadRequest, "invalid update versions")
	case errors.Is(err, appupdate.ErrBusy):
		writeErr(w, http.StatusConflict, "正在更新中，请稍候")
	case errors.Is(err, appupdate.ErrPermission):
		writeErr(w, http.StatusForbidden, "应用目录不可写，请将 Lumi 移至应用程序目录后重试，或使用完整安装包")
	case errors.Is(err, appupdate.ErrUnsupported):
		writeErr(w, http.StatusUnprocessableEntity, "当前运行模式不支持自动更新，请下载完整安装包")
	case err != nil:
		// Never expose local paths, file contents, or signed download URLs.
		writeErr(w, http.StatusUnprocessableEntity, "自动更新失败，请稍后重试或下载完整安装包")
	default:
		writeJSON(w, http.StatusOK, result)
		if s.mobile != nil {
			return
		}
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		go func() {
			time.Sleep(250 * time.Millisecond)
			s.requestUpdateExit()
		}()
	}
}
