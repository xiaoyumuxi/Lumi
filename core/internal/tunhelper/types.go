package tunhelper

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"nexa-core/internal/model"
)

const (
	Label      = "io.github.xiaoyumuxi.lumi.helper"
	DefaultDir = "/Library/Application Support/Lumi"
	PlistPath  = "/Library/LaunchDaemons/io.github.xiaoyumuxi.lumi.helper.plist"

	maxConfigBytes = 8 << 20 // 8 MiB
)

// Status describes the privileged TUN helper service state.
type Status struct {
	Supported bool `json:"supported"`
	Installed bool `json:"installed"`
	Running   bool `json:"running"`
	UpToDate  bool `json:"upToDate"`
}

// InfoResponse is returned by GET /v1/info from the helper daemon.
type InfoResponse struct {
	OK        bool   `json:"ok"`
	SHA256    string `json:"sha256"`
	PID       int    `json:"pid"`
	WorkerPID int    `json:"workerPid"`
}

// StartRequest is sent to POST /v1/worker/start on the helper Unix socket.
type StartRequest struct {
	Config    string                `json:"config"`
	Tailscale model.TailscaleConfig `json:"tailscale"`
	IPCAddr   string                `json:"ipcAddr"`
}

// StartResponse is returned by POST /v1/worker/start.
type StartResponse struct {
	OK    bool   `json:"ok"`
	PID   int    `json:"pid,omitempty"`
	Error string `json:"error,omitempty"`
}

// StopRequest is sent to POST /v1/worker/stop.
type StopRequest struct {
	PID int `json:"pid,omitempty"`
}

type helperMeta struct {
	UID    int    `json:"uid"`
	Home   string `json:"home"`
	SHA256 string `json:"sha256"`
}

// ValidateIPCAddr enforces that worker IPC only binds to 127.0.0.1 on an unprivileged port.
func ValidateIPCAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid ipc address: %w", err)
	}
	if host != "127.0.0.1" {
		return fmt.Errorf("ipc address must bind 127.0.0.1, got %q", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1024 || port > 65535 {
		return fmt.Errorf("ipc port must be in 1024..65535, got %q", portStr)
	}
	return nil
}

// ValidateConfigPaths ensures any writable file paths referenced inside the compiled
// sing-box config resolve strictly within allowedHome (preventing arbitrary root writes).
func ValidateConfigPaths(rawConfig []byte, allowedHome string) error {
	if len(rawConfig) == 0 || len(rawConfig) > maxConfigBytes {
		return fmt.Errorf("config size out of bounds (%d bytes)", len(rawConfig))
	}
	var cfg map[string]any
	if err := json.Unmarshal(rawConfig, &cfg); err != nil {
		return fmt.Errorf("invalid sing-box config json: %w", err)
	}
	if allowedHome == "" {
		return errors.New("missing allowed home directory")
	}
	cleanHome, err := resolvePathSafe(allowedHome)
	if err != nil {
		return fmt.Errorf("resolve allowed home: %w", err)
	}

	check := func(field, p string) error {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil
		}
		if !filepath.IsAbs(p) {
			return fmt.Errorf("%s must be absolute: %q", field, p)
		}
		resolved, err := resolvePathSafe(p)
		if err != nil {
			return fmt.Errorf("resolve %s: %w", field, err)
		}
		rel, err := filepath.Rel(cleanHome, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%s escapes allowed home directory: %q", field, p)
		}
		return nil
	}

	if logObj, ok := cfg["log"].(map[string]any); ok {
		if out, _ := logObj["output"].(string); out != "" {
			if err := check("log.output", out); err != nil {
				return err
			}
		}
	}
	if expObj, ok := cfg["experimental"].(map[string]any); ok {
		if cacheObj, ok := expObj["cache_file"].(map[string]any); ok {
			if p, _ := cacheObj["path"].(string); p != "" {
				if err := check("experimental.cache_file.path", p); err != nil {
					return err
				}
			}
		}
	}
	if eps, ok := cfg["endpoints"].([]any); ok {
		for i, item := range eps {
			ep, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if sd, _ := ep["state_directory"].(string); sd != "" {
				if err := check(fmt.Sprintf("endpoints[%d].state_directory", i), sd); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// resolvePathSafe resolves symlinks on the deepest existing ancestor of p and re-joins the tail.
func resolvePathSafe(p string) (string, error) {
	cleaned := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return resolved, nil
	}
	var tail []string
	cur := cleaned
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned, nil
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Join(parts...), nil
		}
	}
}

type shaCacheEntry struct {
	path    string
	size    int64
	modUnix int64
	sum     string
}

var (
	shaCacheMu sync.Mutex
	shaCache   shaCacheEntry
)

// FileSHA256 computes and caches the lowercase hex SHA-256 digest of a file.
func FileSHA256(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	shaCacheMu.Lock()
	if shaCache.path == path && shaCache.size == info.Size() && shaCache.modUnix == info.ModTime().UnixNano() && shaCache.sum != "" {
		sum := shaCache.sum
		shaCacheMu.Unlock()
		return sum, nil
	}
	shaCacheMu.Unlock()

	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	shaCacheMu.Lock()
	shaCache = shaCacheEntry{
		path:    path,
		size:    info.Size(),
		modUnix: info.ModTime().UnixNano(),
		sum:     sum,
	}
	shaCacheMu.Unlock()
	return sum, nil
}
