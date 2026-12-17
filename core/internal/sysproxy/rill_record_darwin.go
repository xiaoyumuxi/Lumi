//go:build darwin && !ios

package sysproxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const rillFilename = "rill-system-proxy.json"
const rillMaxRecord = 1 << 20

type rillService struct {
	Name    string
	Before  rillSOCKS
	Domains []string
	// Write-ahead markers: even a failed command may have changed the system.
	SOCKSPending   bool
	DomainsPending bool
	Restoring      bool
}

type rillRecord struct {
	Version  int
	Target   rillSOCKS
	Bypass   []string
	Services []rillService
}

func (r rillRecord) valid() bool {
	if r.Version != 1 || !r.Target.Enabled || r.Target.Host != "127.0.0.1" || !r.Target.valid() ||
		!rillDomainsValid(r.Bypass) || len(r.Services) == 0 {
		return false
	}
	seen := make(map[string]bool)
	for _, s := range r.Services {
		if !rillServiceName(s.Name) || seen[s.Name] || s.Before.Enabled || !s.Before.valid() ||
			!rillDomainsValid(s.Domains) || (s.Restoring && !s.SOCKSPending) {
			return false
		}
		seen[s.Name] = true
	}
	return true
}

// The checksum detects accidental damage, not a malicious writer with our UID.
func (r rillRecord) encode() ([]byte, error) {
	body, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Record   json.RawMessage
		Checksum [32]byte
	}{body, sha256.Sum256(body)})
}

type rillStore struct {
	dir  *os.File
	path string
}

func openRillStore(dir string) (*rillStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("Rill requires a data directory")
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	// Serialize recovery and acquisition across processes without a stale lock file.
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("lock Rill data directory: %w", err)
	}
	return &rillStore{f, filepath.Join(dir, rillFilename)}, nil
}

func (store *rillStore) load() (*rillRecord, error) {
	info, err := os.Lstat(store.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode() != 0600 || !info.Mode().IsRegular() {
		return nil, errors.New("unsafe Rill recovery file")
	}
	f, err := os.OpenFile(store.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, rillMaxRecord+1))
	if err != nil {
		return nil, err
	}
	var saved struct{ Record rillRecord }
	if len(data) > rillMaxRecord || json.Unmarshal(data, &saved) != nil || !saved.Record.valid() {
		return nil, errors.New("invalid Rill recovery record")
	}
	// Canonical encoding also rejects extra, missing and duplicate fields.
	canonical, err := saved.Record.encode()
	if err != nil || !bytes.Equal(data, canonical) {
		return nil, errors.New("damaged Rill recovery record")
	}
	return &saved.Record, nil
}

func (store *rillStore) save(r *rillRecord) error {
	data, err := r.encode()
	if err != nil {
		return err
	}
	if len(data) > rillMaxRecord || !r.valid() {
		return errors.New("cannot persist Rill recovery record")
	}
	f, err := os.CreateTemp(store.dir.Name(), ".rill-proxy-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	if err = os.Rename(f.Name(), store.path); err != nil {
		return err
	}
	return store.dir.Sync()
}
