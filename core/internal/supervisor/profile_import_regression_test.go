package supervisor

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"nexa-core/internal/model"
)

func TestImportPlainJSONWithBPFName(t *testing.T) {
	const cfg = `{"outbounds":[{"type":"direct","tag":"direct"}]}`
	for _, prefix := range []string{"", "\ufeff \n"} {
		s := testSupervisor(t)
		body, _ := json.Marshal(map[string]any{"name": "example.bpf", "dataBase64": []byte(prefix + cfg)})
		w := httptest.NewRecorder()
		s.handleProfilesImportFile(w, httptest.NewRequest("POST", "/", bytes.NewReader(body)))
		var p model.Profile
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &p) != nil || p.Format != "sing-box" || p.RawConfig != cfg {
			t.Fatalf("unexpected import: %d %s", w.Code, w.Body.String())
		}
	}
}

func TestStatePermissionErrorNotTun(t *testing.T) {
	got := formatWorkerExit(nil, "INFO startup\nworker error: tsnet: open /test/tailscaled.state: permission denied", "", true)
	if !strings.Contains(got, "tailscaled.state") || strings.Contains(got, "INFO startup") || strings.Contains(got, "sudo") {
		t.Fatal(got)
	}
}
