// Package updatesig verifies Lumi's signed desktop update manifests.
//
// Release CI signs the exact manifest bytes with an Ed25519 key kept in the
// source repository's secrets. Clients and the privileged TUN helper trust only
// the public key compiled in below, never keys or paths from the network.
package updatesig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// PublicKey is the release signing key (Ed25519, base64).
const PublicKey = "mCLj0VCuR6SJMQNjZllRwJnPYmohi+AzLrTCKVl1B/k="

const (
	AppID       = "io.github.xiaoyumuxi.lumi"
	Schema      = 1
	MaxEnvelope = 4 << 20
	MaxFileSize = 512 << 20
	MaxTotal    = 2 << 30
	MaxFiles    = 20000
	domain      = "lumi-update-manifest-v1\n"
)

var ErrInvalid = errors.New("invalid signed update manifest")

type File struct {
	Path   string `json:"path"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type Package struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type Delta struct {
	From string `json:"from"`
	Package
	// Bases maps a target path patched from the old file at the same path to
	// the SHA-256 of that old file.
	Bases map[string]string `json:"bases"`
}

type Manifest struct {
	Schema   int     `json:"schema"`
	App      string  `json:"app"`
	Version  string  `json:"version"`
	Platform string  `json:"platform"`
	Root     string  `json:"root"`
	Files    []File  `json:"files"`
	Full     Package `json:"full"`
	Delta    *Delta  `json:"delta,omitempty"`
}

type Envelope struct {
	Manifest  string `json:"manifest"`
	Signature string `json:"signature"`
}

// Roots maps supported platforms to the installed directory name.
var Roots = map[string]string{"macOS-arm64": "Lumi.app", "Windows-x64": "Lumi"}

// Message is what the release key signs.
func Message(manifest []byte) []byte {
	return append([]byte(domain), manifest...)
}

// ParseVersion accepts only canonical X.Y.Z numeric versions.
func ParseVersion(s string) ([3]uint64, bool) {
	var parts [3]uint64
	fields := strings.Split(s, ".")
	if len(fields) != len(parts) {
		return parts, false
	}
	for i, field := range fields {
		n, err := strconv.ParseUint(field, 10, 53)
		if err != nil || strconv.FormatUint(n, 10) != field {
			return parts, false
		}
		parts[i] = n
	}
	return parts, true
}

// CompareVersions returns -1, 0 or 1; ok is false for invalid versions.
func CompareVersions(a, b string) (int, bool) {
	x, ok1 := ParseVersion(a)
	y, ok2 := ParseVersion(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	return slices.Compare(x[:], y[:]), true
}

func validSum(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// ValidPath accepts slash-separated relative paths without special segments.
func ValidPath(p string) bool {
	if p == "" || len(p) > 1024 || strings.ContainsAny(p, "\\:\x00") || strings.HasPrefix(p, "/") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.TrimRight(seg, ". ") != seg {
			return false
		}
	}
	return true
}

func (p Package) valid(name string) bool {
	return p.Name == name && p.Size > 0 && p.Size <= MaxTotal && validSum(p.SHA256)
}

// Validate checks every structural invariant of a manifest.
func (m *Manifest) Validate() error {
	root, ok := Roots[m.Platform]
	if m.Schema != Schema || m.App != AppID || !ok || m.Root != root {
		return ErrInvalid
	}
	if _, ok := ParseVersion(m.Version); !ok {
		return ErrInvalid
	}
	if len(m.Files) == 0 || len(m.Files) > MaxFiles {
		return ErrInvalid
	}
	seen := make(map[string]bool, len(m.Files))
	dirs := map[string]bool{}
	var total int64
	for _, f := range m.Files {
		key := strings.ToLower(f.Path)
		if !ValidPath(f.Path) || seen[key] || (f.Mode != 0o644 && f.Mode != 0o755) ||
			f.Size < 0 || f.Size > MaxFileSize || !validSum(f.SHA256) {
			return ErrInvalid
		}
		seen[key] = true
		for i := strings.LastIndexByte(key, '/'); i > 0; i = strings.LastIndexByte(key[:i], '/') {
			dirs[key[:i]] = true
		}
		total += f.Size
		if total > MaxTotal {
			return ErrInvalid
		}
	}
	for dir := range dirs {
		if seen[dir] { // a file cannot also be a directory
			return ErrInvalid
		}
	}
	if !m.Full.valid(fmt.Sprintf("Lumi-%s-%s.update.zip", m.Version, m.Platform)) {
		return ErrInvalid
	}
	if d := m.Delta; d != nil {
		if c, ok := CompareVersions(d.From, m.Version); !ok || c >= 0 ||
			!d.Package.valid(fmt.Sprintf("Lumi-%s-%s.from-%s.update.zip", m.Version, m.Platform, d.From)) {
			return ErrInvalid
		}
		for p, sum := range d.Bases {
			if !seen[strings.ToLower(p)] || !ValidPath(p) || !validSum(sum) {
				return ErrInvalid
			}
		}
	}
	return nil
}

// File returns the manifest entry for an exact path.
func (m *Manifest) File(path string) (File, bool) {
	for _, f := range m.Files {
		if f.Path == path {
			return f, true
		}
	}
	return File{}, false
}

func strictJSON(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrInvalid
	}
	return nil
}

// Verify checks the envelope signature with the compiled-in key and returns
// the validated manifest together with its signed bytes.
func Verify(envelope []byte) (*Manifest, error) {
	return verifyWith(envelope, PublicKey)
}

func verifyWith(envelope []byte, publicKey string) (*Manifest, error) {
	key, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || len(envelope) > MaxEnvelope {
		return nil, ErrInvalid
	}
	var env Envelope
	if strictJSON(envelope, &env) != nil {
		return nil, ErrInvalid
	}
	raw, err1 := base64.StdEncoding.DecodeString(env.Manifest)
	sig, err2 := base64.StdEncoding.DecodeString(env.Signature)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(ed25519.PublicKey(key), Message(raw), sig) {
		return nil, ErrInvalid
	}
	var m Manifest
	if strictJSON(raw, &m) != nil || m.Validate() != nil {
		return nil, ErrInvalid
	}
	return &m, nil
}

// Sign builds an envelope; used by release tooling and tests.
func Sign(manifest []byte, seed []byte) ([]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, ErrInvalid
	}
	key := ed25519.NewKeyFromSeed(seed)
	sig := ed25519.Sign(key, Message(manifest))
	return json.Marshal(Envelope{
		Manifest:  base64.StdEncoding.EncodeToString(manifest),
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
}
