package storage

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"nexa-core/internal/model"
)

const starterClashYAML = `mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
proxies: []
proxy-groups:
  - name: "节点选择"
    type: select
    proxies:
      - DIRECT
rules:
  - IP-CIDR,100.64.0.0/10,tailscale
  - GEOIP,LAN,DIRECT
  - GEOSITE,CN,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,节点选择
`

const starterSingBoxJSON = `{
  "log": { "level": "info", "timestamp": true },
  "endpoints": [
    {
      "type": "tailscale",
      "tag": "tailscale",
      "hostname": "nexa-macos",
      "accept_routes": true,
      "exit_node_allow_lan_access": true
    }
  ],
  "outbounds": [
    { "type": "direct", "tag": "DIRECT" }
  ],
  "route": {
    "final": "DIRECT"
  }
}
`

// Store manages thread-safe JSON persistence under dataDir.
type Store struct {
	mu      sync.RWMutex
	dataDir string

	settings  model.Settings
	profiles  []model.Profile
	tailscale model.TailscaleConfig
}

// New initializes the data directory and loads or seeds state files.
func New(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "tailscale-state"), 0o755); err != nil {
		return nil, fmt.Errorf("create tailscale state dir: %w", err)
	}

	s := &Store{
		dataDir:   dataDir,
		settings:  model.DefaultSettings(),
		tailscale: model.DefaultTailscaleConfig(),
	}

	if err := s.loadOrSeed(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) DataDir() string {
	return s.dataDir
}

func (s *Store) ActiveConfigPath() string {
	return filepath.Join(s.dataDir, "active-config.json")
}

func (s *Store) CrashLogPath() string {
	return filepath.Join(s.dataDir, "crash.log")
}

func (s *Store) ProxyDirtyPath() string {
	return filepath.Join(s.dataDir, "proxy.dirty")
}

func (s *Store) settingsPath() string {
	return filepath.Join(s.dataDir, "settings.json")
}

func (s *Store) profilesPath() string {
	return filepath.Join(s.dataDir, "profiles.json")
}

const tailscaleFile = "tailscale.json"
const maxTailscaleSize = 1 << 20

// ReadTailscale is also used by the elevated worker. Do not seed or modify
// files there, follow links out of the data directory, or read unbounded data.
func ReadTailscale(dataDir string) (model.TailscaleConfig, error) {
	cfg := model.DefaultTailscaleConfig()
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return cfg, err
	}
	defer root.Close()
	info, err := root.Lstat(tailscaleFile)
	if err != nil {
		return cfg, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxTailscaleSize {
		return cfg, fmt.Errorf("invalid Tailscale preferences file")
	}
	f, err := root.Open(tailscaleFile)
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTailscaleSize+1))
	// Decode into the defaults for legacy files, but reject a null document.
	target := &cfg
	if err != nil || len(data) > maxTailscaleSize || json.Unmarshal(data, &target) != nil || target == nil {
		return model.TailscaleConfig{}, fmt.Errorf("cannot decode Tailscale preferences")
	}
	if err := cfg.ValidateTransport(); err != nil {
		return model.TailscaleConfig{}, err
	}
	return cfg, nil
}

func (s *Store) writeTailscale(cfg model.TailscaleConfig) error {
	if err := cfg.ValidateTransport(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if len(data) >= maxTailscaleSize {
		return fmt.Errorf("Tailscale preferences too large")
	}
	return writeFileAtomic(filepath.Join(s.dataDir, tailscaleFile), append(data, '\n'), 0o600)
}

func (s *Store) loadOrSeed() error {
	if err := readJSON(s.settingsPath(), &s.settings); err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		if err := writeJSONAtomic(s.settingsPath(), s.settings); err != nil {
			return err
		}
	}

	if cfg, err := ReadTailscale(s.dataDir); err == nil {
		s.tailscale = cfg
	} else {
		if !os.IsNotExist(err) {
			return err
		}
		if err := s.writeTailscale(s.tailscale); err != nil {
			return err
		}
	}

	if err := readJSON(s.profilesPath(), &s.profiles); err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		nowMs := time.Now().UnixMilli()
		s.profiles = []model.Profile{
			{
				ID:              "local-default",
				Name:            "Nexa 默认配置",
				Kind:            "local",
				Updated:         nowMs,
				Nodes:           1,
				Format:          "Clash",
				InjectTailscale: true,
				RawConfig:       starterClashYAML,
			},
			{
				ID:              "tailscale-only",
				Name:            "tailscale-only",
				Kind:            "local",
				Updated:         nowMs,
				Nodes:           1,
				Format:          "sing-box",
				InjectTailscale: true,
				RawConfig:       starterSingBoxJSON,
			},
		}
		if err := writeJSONAtomic(s.profilesPath(), s.profiles); err != nil {
			return err
		}
	}

	// Ensure active profile points to a valid profile.
	if _, ok := s.findProfileLocked(s.settings.ActiveProfileID); !ok && len(s.profiles) > 0 {
		s.settings.ActiveProfileID = s.profiles[0].ID
		_ = writeJSONAtomic(s.settingsPath(), s.settings)
	}
	return nil
}

func (s *Store) findProfileLocked(id string) (model.Profile, bool) {
	for _, p := range s.profiles {
		if p.ID == id {
			return p, true
		}
	}
	return model.Profile{}, false
}

func (s *Store) Settings() model.Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.settings
}

func (s *Store) SaveSettings(next model.Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writeJSONAtomic(s.settingsPath(), next); err != nil {
		return err
	}
	s.settings = next
	return nil
}

func (s *Store) Tailscale() model.TailscaleConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tailscale
}

func (s *Store) SaveTailscale(next model.TailscaleConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writeTailscale(next); err != nil {
		return err
	}
	s.tailscale = next
	return nil
}

func (s *Store) Profiles() []model.Profile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.Profile, len(s.profiles))
	copy(out, s.profiles)
	return out
}

func (s *Store) Profile(id string) (model.Profile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findProfileLocked(id)
}

func IsStarterProfile(p model.Profile) bool {
	return p.ID == "local-default" && p.RawConfig == starterClashYAML
}

func (s *Store) ActiveProfile() (model.Profile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if p, ok := s.findProfileLocked(s.settings.ActiveProfileID); ok {
		return p, true
	}
	if len(s.profiles) > 0 {
		return s.profiles[0], true
	}
	return model.Profile{}, false
}

func (s *Store) UpsertProfile(p model.Profile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]model.Profile, len(s.profiles))
	copy(next, s.profiles)
	found := false
	for i := range next {
		if next[i].ID == p.ID {
			next[i] = p
			found = true
			break
		}
	}
	if !found {
		next = append(next, p)
	}
	if err := writeJSONAtomic(s.profilesPath(), next); err != nil {
		return err
	}
	s.profiles = next
	return nil
}

func (s *Store) DeleteProfile(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]model.Profile, 0, len(s.profiles))
	for _, p := range s.profiles {
		if p.ID != id {
			next = append(next, p)
		}
	}
	if len(next) == 0 {
		return fmt.Errorf("cannot delete the last profile")
	}
	if err := writeJSONAtomic(s.profilesPath(), next); err != nil {
		return err
	}
	s.profiles = next
	if s.settings.ActiveProfileID == id {
		s.settings.ActiveProfileID = next[0].ID
		_ = writeJSONAtomic(s.settingsPath(), s.settings)
	}
	return nil
}

func (s *Store) WriteActiveConfig(data []byte) error {
	return writeFileAtomic(s.ActiveConfigPath(), data, 0o644)
}

func (s *Store) SetProxyDirty(dirty bool) error {
	path := s.ProxyDirtyPath()
	if dirty {
		return writeFileAtomic(path, []byte(time.Now().Format(time.RFC3339)+"\n"), 0o644)
	}
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (s *Store) IsProxyDirty() bool {
	_, err := os.Stat(s.ProxyDirtyPath())
	return err == nil
}

func (s *Store) ReadCrashTail() string {
	data, err := os.ReadFile(s.CrashLogPath())
	if err != nil || len(data) == 0 {
		return ""
	}
	if len(data) > 4096 {
		data = data[len(data)-4096:]
	}
	return string(data)
}

func readJSON(path string, target any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(data, '\n'), 0o644)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
