package appupdate

import (
	"os"
	"testing"
)

func TestTranslocationSource(t *testing.T) {
	const mount = "/private/var/folders/example/T/AppTranslocation/uuid"
	const app = mount + "/d/Lumi.app"
	for source, want := range map[string]bool{
		"/Applications/Lumi.app": true,
		"/Users/test/Applications/Lumi.app": true,
		"/Volumes/Lumi/Lumi.app": false,
		"/Applications/Other.app": false,
		"/Users/other/Applications/Lumi.app": false,
		"/Users/test/Downloads/Lumi.app": false,
		"": false,
	} {
		if validMountSource(app, mount, source, "/Users/test") != want {
			t.Errorf("unexpected source decision for %q", source)
		}
	}
	if validMountSource(app, mount+"2", "/Applications/Lumi.app", "") {
		t.Fatal("accepted unrelated mount")
	}
}

func TestLiveTranslocation(t *testing.T) {
	exe := os.Getenv("LUMI_TEST_TRANSLOCATED_CORE")
	if exe == "" {
		t.Skip("requires an active macOS AppTranslocation mount")
	}
	got, err := detectAppRoot(exe, "darwin")
	if err != nil || got != "/Applications/Lumi.app" {
		t.Fatalf("resolved %q: %v", got, err)
	}
}
