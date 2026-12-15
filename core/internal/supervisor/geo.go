package supervisor

import (
	"net/http"

	"nexa-core/internal/geodata"
)

func (s *Supervisor) handleGeoStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": geodata.Status(s.store.DataDir()),
	})
}

func (s *Supervisor) handleGeoUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	proxyPort := 0
	if s.Status().CoreState == "running" {
		proxyPort = s.store.Settings().MixedPort
	}
	items, err := geodata.UpdateAll(r.Context(), s.store.DataDir(), proxyPort)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if s.Status().CoreState == "running" {
		_ = s.RestartWorker()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
	})
}
