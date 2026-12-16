package supervisor

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"nexa-core/internal/model"
)

func TestVPNErrorAfterDetachAndPolling(t *testing.T) {
	s := NewEmbedded(testSupervisor(t).store, nil)
	if err := s.StartWorker(); err == nil {
		t.Fatal("started without descriptor")
	} else if st := s.Status(); st.CoreState != "error" || st.LastError != err.Error() {
		t.Fatalf("missing worker failure: %q", st.LastError)
	}
	tail := strings.Repeat("start outbound: ", 50) + "urltest[自动选择]: invalid interval"
	s.ReportVPNError("start sing-box: https://private:private@host/private?token=private\n" +
		`{"password":"private value","uuid":"private"}` + "\nAuthorization: Bearer private\n" +
		"ss://private@host token=private\n" + tail)
	s.AttachDevice(nil)
	if err := s.RestartWorker(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/status", nil))
		var st model.DaemonStatus
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &st) != nil || st.CoreState != "error" ||
			strings.Contains(w.Body.String(), "private") || !strings.HasSuffix(st.LastError, tail) {
			t.Fatalf("unsafe or truncated status: %q", st.LastError)
		}
	}
}
