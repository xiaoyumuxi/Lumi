package converter

import (
	"testing"

	"nexa-core/internal/model"
)

func TestImportedExitPrecedence(t *testing.T) {
	for _, tc := range []struct{ imported, pref, want string }{
		{"100.64.0.2", "old-display-name", "100.64.0.2"},
		{"100.64.0.2", "100.64.0.3", "100.64.0.3"},
		{"", "host", "host"},
	} {
		raw := []map[string]any{{"type": "tailscale", "exit_node": tc.imported}}
		got, _ := mergeTailscaleEndpoint(raw, nil, model.TailscaleConfig{ExitNode: tc.pref}, ".")
		if got[0]["exit_node"] != tc.want {
			t.Errorf("%+v: got %v", tc, got[0]["exit_node"])
		}
	}
}
