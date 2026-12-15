package updatesig

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func sampleManifest() Manifest {
	sum := strings.Repeat("a", 64)
	return Manifest{
		Schema:   Schema,
		App:      AppID,
		Version:  "0.0.4",
		Platform: "macOS-arm64",
		Root:     "Lumi.app",
		Files: []File{
			{Path: "Contents/Info.plist", Mode: 0o644, Size: 120, SHA256: sum},
			{Path: "Contents/MacOS/nexa-core", Mode: 0o755, Size: 1024, SHA256: sum},
		},
		Full: Package{
			Name:   "Lumi-0.0.4-macOS-arm64.update.zip",
			Size:   2048,
			SHA256: sum,
		},
		Delta: &Delta{
			From: "0.0.3",
			Package: Package{
				Name:   "Lumi-0.0.4-macOS-arm64.from-0.0.3.update.zip",
				Size:   512,
				SHA256: sum,
			},
			Bases: map[string]string{
				"Contents/MacOS/nexa-core": strings.Repeat("b", 64),
			},
		},
	}
}

func TestSignAndVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	m := sampleManifest()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Sign(raw, priv.Seed())
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifyWith(env, pubB64)
	if err != nil {
		t.Fatalf("verifyWith failed: %v", err)
	}
	if got.Version != "0.0.4" || got.Delta == nil || got.Delta.From != "0.0.3" {
		t.Fatalf("unexpected manifest: %+v", got)
	}

	// Tampered signature must fail.
	var parsed Envelope
	_ = json.Unmarshal(env, &parsed)
	sig, _ := base64.StdEncoding.DecodeString(parsed.Signature)
	sig[0] ^= 0xff
	parsed.Signature = base64.StdEncoding.EncodeToString(sig)
	badEnv, _ := json.Marshal(parsed)
	if _, err := verifyWith(badEnv, pubB64); err == nil {
		t.Fatal("expected tampered signature to fail")
	}

	// Wrong public key must fail.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := verifyWith(env, base64.StdEncoding.EncodeToString(otherPub)); err == nil {
		t.Fatal("expected wrong key to fail")
	}
}

func TestManifestValidation(t *testing.T) {
	valid := sampleManifest()
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Manifest)
	}{
		{"bad schema", func(m *Manifest) { m.Schema = 2 }},
		{"bad app", func(m *Manifest) { m.App = "other" }},
		{"bad platform", func(m *Manifest) { m.Platform = "linux-x64" }},
		{"mismatched root", func(m *Manifest) { m.Root = "Lumi" }},
		{"bad version", func(m *Manifest) { m.Version = "v0.0.4" }},
		{"empty files", func(m *Manifest) { m.Files = nil }},
		{"path traversal", func(m *Manifest) { m.Files[0].Path = "../evil" }},
		{"abs path", func(m *Manifest) { m.Files[0].Path = "/etc/passwd" }},
		{"backslash", func(m *Manifest) { m.Files[0].Path = `a\b` }},
		{"case duplicate", func(m *Manifest) {
			m.Files = append(m.Files, File{Path: "contents/info.plist", Mode: 0o644, Size: 1, SHA256: strings.Repeat("a", 64)})
		}},
		{"file also dir", func(m *Manifest) {
			m.Files = append(m.Files, File{Path: "Contents", Mode: 0o644, Size: 1, SHA256: strings.Repeat("a", 64)})
		}},
		{"bad mode", func(m *Manifest) { m.Files[0].Mode = 0o777 }},
		{"bad full name", func(m *Manifest) { m.Full.Name = "other.zip" }},
		{"delta not older", func(m *Manifest) { m.Delta.From = "0.0.4" }},
		{"delta base unknown", func(m *Manifest) { m.Delta.Bases["nonexistent"] = strings.Repeat("b", 64) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := sampleManifest()
			tc.mutate(&m)
			if err := m.Validate(); err == nil {
				t.Fatalf("expected %s to fail validation", tc.name)
			}
		})
	}
}
