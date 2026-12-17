package sysproxy

import (
	"strings"
	"testing"
)

func TestParseBypassAndGeneratePAC(t *testing.T) {
	items := ParseBypass("localhost, 127.0.0.1; 192.168.0.0/16\n*.local, localhost")
	if len(items) != 4 {
		t.Fatalf("expected 4 unique entries, got %v", items)
	}
	pac := GeneratePAC("127.0.0.1", 7890, items)
	if strings.Count(pac, "DIRECT") != 1 || strings.Contains(pac, "; DIRECT") {
		t.Fatal("only explicit bypass rules may return DIRECT")
	}
	for _, want := range []string{
		`function FindProxyForURL(url, host)`,
		`isPlainHostName(host)`,
		`isInNet(host, "192.168.0.0", "255.255.0.0")`,
		`shExpMatch(host, "*.local")`,
		`PROXY 127.0.0.1:7890; SOCKS5 127.0.0.1:7890";`,
	} {
		if !strings.Contains(pac, want) {
			t.Fatalf("PAC missing %q:\n%s", want, pac)
		}
	}
}
