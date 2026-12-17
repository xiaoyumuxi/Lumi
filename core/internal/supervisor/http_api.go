package supervisor

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"nexa-core/internal/autostart"
	"nexa-core/internal/converter"
	"nexa-core/internal/model"
	"nexa-core/internal/sysproxy"
	"nexa-core/internal/worker"
)

// Handler exposes the single-origin HTTP + WebSocket Control API on :9091.
func (s *Supervisor) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/pac", s.handlePAC)
	mux.HandleFunc("/api/v1/connectivity", s.handleConnectivity)
	mux.HandleFunc("/api/v1/status", s.handleStatus)
	mux.HandleFunc("/api/v1/core/start", s.handleCoreStart)
	mux.HandleFunc("/api/v1/core/stop", s.handleCoreStop)
	mux.HandleFunc("/api/v1/core/restart", s.handleCoreRestart)
	mux.HandleFunc("/api/v1/core/releases", s.handleCoreReleases)
	mux.HandleFunc("/api/v1/geo/status", s.handleGeoStatus)
	mux.HandleFunc("/api/v1/geo/update", s.handleGeoUpdate)
	mux.HandleFunc("/api/v1/backup/export", s.handleBackupExport)
	mux.HandleFunc("/api/v1/backup/import", s.handleBackupImport)
	mux.HandleFunc("/api/v1/backup/webdav/test", s.handleWebDAVTest)
	mux.HandleFunc("/api/v1/backup/webdav/upload", s.handleWebDAVUpload)
	mux.HandleFunc("/api/v1/backup/webdav/download", s.handleWebDAVDownload)
	mux.HandleFunc("/api/v1/tun/service", s.handleTunServiceStatus)
	mux.HandleFunc("/api/v1/tun/service/install", s.handleTunServiceInstall)
	mux.HandleFunc("/api/v1/tun/service/uninstall", s.handleTunServiceUninstall)
	mux.HandleFunc("/api/v1/settings", s.handleSettings)
	mux.HandleFunc("/api/v1/profiles", s.handleProfilesRoot)
	mux.HandleFunc("/api/v1/profiles/import", s.handleProfilesImport)
	mux.HandleFunc("/api/v1/profiles/import-file", s.handleProfilesImportFile)
	mux.HandleFunc("/api/v1/profiles/", s.handleProfileByID)
	mux.HandleFunc("/api/v1/proxies/delay-ws", s.handleProxiesDelayWS)
	mux.HandleFunc("/api/v1/tailscale/status", s.handleTailscaleStatus)
	mux.HandleFunc("/api/v1/tailscale/config", s.handleTailscaleConfig)
	mux.HandleFunc("/api/v1/tailscale/ping", s.handleTailscalePing)
	mux.HandleFunc("/api/v1/tailscale/login", s.handleTailscaleLogin)
	mux.HandleFunc("/api/v1/tailscale/logout", s.handleTailscaleLogout)
	mux.HandleFunc("/api/v1/rules", s.handleRules)
	mux.HandleFunc("/api/v1/rules/match", s.handleRulesMatch)
	mux.HandleFunc("/api/v1/clash/", s.handleClashProxy)

	api := http.NewServeMux()
	api.HandleFunc(applyUpdatePath, s.handleAppUpdate)
	api.Handle("/", corsMiddleware(mux))
	return api
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Supervisor) handlePAC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	st := s.store.Settings()
	port := st.MixedPort
	if port <= 0 {
		port = 7890
	}
	pac := sysproxy.GeneratePAC("127.0.0.1", port, sysproxy.ParseBypass(st.SystemProxyBypass))
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(pac))
}

func (s *Supervisor) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.Status())
}

func (s *Supervisor) handleCoreStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.StartWorker(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !rillRequested() && s.store.Settings().SystemProxy {
		_ = s.applySystemProxy(true)
	}
	writeJSON(w, http.StatusOK, s.Status())
}

func (s *Supervisor) handleCoreStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.StopWorker(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.Status())
}

func (s *Supervisor) handleCoreRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.RestartWorker(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.Status())
}

func (s *Supervisor) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		st := s.store.Settings()
		if rillRequested() {
			st.Engine = "rill"
		}
		writeJSON(w, http.StatusOK, st)
		return
	}
	if r.Method != http.MethodPatch {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if rillRequested() {
		s.rillPatch.Lock()
		defer s.rillPatch.Unlock()
	}
	prev := s.store.Settings()
	var patch map[string]any
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	rawPrev, _ := json.Marshal(prev)
	var merged map[string]any
	_ = json.Unmarshal(rawPrev, &merged)
	for k, v := range patch {
		merged[k] = v
	}
	rawNext, _ := json.Marshal(merged)
	var next model.Settings
	if err := json.Unmarshal(rawNext, &next); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// A development worker is process-local, never persisted as the default.
	next.Engine = "sing-box"
	if rillRequested() {
		if err := validateRillSettings(next); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if next.SystemProxyMode != "pac" {
		next.SystemProxyMode = "manual"
	}
	if next.LaunchAtLogin != prev.LaunchAtLogin && s.mobile == nil {
		if err := autostart.Set(next.LaunchAtLogin, s.selfExe); err != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("设置开机自启失败: %v", err))
			return
		}
	}
	// On platforms with a persistent privileged TUN helper (macOS), install/update it
	// once only when the user explicitly turns TUN on and the helper is not ready yet.
	if !rillRequested() && next.TunMode && !prev.TunMode && s.needsElevation() {
		svc := s.TunServiceStatus()
		if svc.Supported && (!svc.Running || !svc.UpToDate) {
			if err := s.InstallTunService(); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}
	if err := s.store.SaveSettings(next); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Update system proxy live if changed.
	proxyChanged := next.SystemProxy != prev.SystemProxy ||
		(next.SystemProxy && (next.MixedPort != prev.MixedPort ||
			next.SystemProxyMode != prev.SystemProxyMode ||
			next.SystemProxyBypass != prev.SystemProxyBypass ||
			next.SystemProxyGuard != prev.SystemProxyGuard))
	if proxyChanged && !rillRequested() {
		if err := s.applySystemProxy(next.SystemProxy); err != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("system proxy error: %v", err))
			return
		}
	}

	prevDNS, _ := json.Marshal(prev.Dns)
	nextDNS, _ := json.Marshal(next.Dns)
	needReload := (rillRequested() && (proxyChanged || next.Mode != prev.Mode)) || next.Engine != prev.Engine ||
		next.TunMode != prev.TunMode ||
		next.TunStack != prev.TunStack ||
		next.StrictRoute != prev.StrictRoute ||
		next.MixedPort != prev.MixedPort ||
		next.ApiPort != prev.ApiPort ||
		next.TunMtu != prev.TunMtu ||
		next.AllowLan != prev.AllowLan ||
		next.IPv6 != prev.IPv6 ||
		next.FakeIP != prev.FakeIP ||
		next.LogLevel != prev.LogLevel ||
		next.DelayTestURL != prev.DelayTestURL ||
		next.ActiveProfileID != prev.ActiveProfileID ||
		!bytes.Equal(prevDNS, nextDNS)

	if needReload {
		if state := s.Status().CoreState; state == "running" || state == "error" {
			if err := s.RestartWorker(); err != nil {
				if rillRequested() {
					if restoreErr := s.store.SaveSettings(prev); restoreErr != nil {
						writeErr(w, http.StatusInternalServerError, "Rill settings rollback failed")
						return
					}
					if state == "running" {
						if restoreErr := s.RestartWorker(); restoreErr != nil {
							writeErr(w, http.StatusInternalServerError, "Rill worker rollback failed")
							return
						}
					}
					writeErr(w, http.StatusInternalServerError, err.Error())
					return
				}
				// If enabling TUN failed (e.g., user canceled admin dialog), revert TUN and restore worker.
				if next.TunMode && !prev.TunMode {
					next.TunMode = false
					_ = s.store.SaveSettings(next)
					_ = s.RestartWorker()
				}
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	} else if next.Mode != prev.Mode {
		_ = s.patchClashMode(next.ApiPort, next.Mode)
	}

	if rillRequested() {
		next.Engine = "rill"
	}
	writeJSON(w, http.StatusOK, next)
}

func (s *Supervisor) handleTunServiceStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.TunServiceStatus())
}

func (s *Supervisor) handleTunServiceInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		EnableTun bool `json:"enableTun"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	if err := s.InstallTunService(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	settings := s.store.Settings()
	if req.EnableTun && !settings.TunMode {
		settings.TunMode = true
		if err := s.store.SaveSettings(settings); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if settings.TunMode {
		if state := s.Status().CoreState; state == "running" || state == "error" || req.EnableTun {
			if err := s.RestartWorker(); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}
	writeJSON(w, http.StatusOK, s.Status())
}

func (s *Supervisor) handleTunServiceUninstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.UninstallTunService(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.Status())
}

func (s *Supervisor) patchClashMode(apiPort int, mode string) error {
	if apiPort <= 0 {
		apiPort = 9090
	}
	body, _ := json.Marshal(map[string]string{"mode": mode})
	req, err := http.NewRequest(http.MethodPatch, fmt.Sprintf("http://127.0.0.1:%d/configs", apiPort), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpCli.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func (s *Supervisor) handleProfilesRoot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profiles":        s.store.Profiles(),
		"activeProfileId": s.store.Settings().ActiveProfileID,
	})
}

func (s *Supervisor) handleProfilesImportFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Path            string `json:"path"`
		Name            string `json:"name"`
		DataBase64      string `json:"dataBase64"`
		InjectTailscale *bool  `json:"injectTailscale"`
		Activate        bool   `json:"activate"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	var raw []byte
	fileName := strings.TrimSpace(req.Name)

	if strings.TrimSpace(req.Path) != "" {
		localPath := strings.TrimSpace(req.Path)
		if strings.HasPrefix(localPath, "file://") {
			if u, err := url.Parse(localPath); err == nil && u.Path != "" {
				localPath = u.Path
			}
		}
		data, err := os.ReadFile(localPath)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("读取文件失败: %v", err))
			return
		}
		raw = data
		if fileName == "" {
			fileName = filepath.Base(localPath)
		}
	} else if strings.TrimSpace(req.DataBase64) != "" {
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.DataBase64))
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("解码文件内容失败: %v", err))
			return
		}
		raw = data
	} else {
		writeErr(w, http.StatusBadRequest, "缺少文件路径或文件内容")
		return
	}

	injectTS := true
	if req.InjectTailscale != nil {
		injectTS = *req.InjectTailscale
	}

	ext := strings.ToLower(filepath.Ext(fileName))
	baseName := strings.TrimSuffix(fileName, filepath.Ext(fileName))
	if baseName == "" {
		baseName = "导入配置"
	}

	var p model.Profile
	id := fmt.Sprintf("p%d", time.Now().UnixMilli())

	if ext == ".bpf" || converter.IsBPF(raw) {
		bpf, err := converter.DecodeBPF(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("解析 .bpf 配置失败: %v", err))
			return
		}
		name := strings.TrimSpace(bpf.Name)
		if name == "" {
			name = baseName
		}
		cfg := strings.TrimSpace(bpf.Config)
		format := "sing-box"
		nodes := countProfileNodes(cfg, format)
		kind := "local"
		remoteURL := ""
		if bpf.Type == 2 && strings.HasPrefix(strings.ToLower(strings.TrimSpace(bpf.RemotePath)), "http") {
			kind = "remote"
			remoteURL = strings.TrimSpace(bpf.RemotePath)
		}
		p = model.Profile{
			ID:              id,
			Name:            name,
			Kind:            kind,
			Format:          format,
			URL:             remoteURL,
			Nodes:           nodes,
			Updated:         time.Now().UnixMilli(),
			InjectTailscale: injectTS,
			RawConfig:       cfg,
		}
		if bpf.AutoUpdate && bpf.AutoUpdateInterval > 0 {
			hours := int(bpf.AutoUpdateInterval / 60)
			if hours < 1 {
				hours = 1
			}
			p.AutoUpdate = hours
		}
	} else {
		text := strings.TrimSpace(string(raw))
		if text == "" {
			writeErr(w, http.StatusBadRequest, "配置文件为空")
			return
		}
		format := "Clash"
		if ext == ".json" || strings.HasPrefix(text, "{") {
			format = "sing-box"
		}
		p = model.Profile{
			ID:              id,
			Name:            baseName,
			Kind:            "local",
			Format:          format,
			Nodes:           countProfileNodes(text, format),
			Updated:         time.Now().UnixMilli(),
			InjectTailscale: injectTS,
			RawConfig:       text,
		}
	}

	if err := s.store.UpsertProfile(p); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Activate {
		settings := s.store.Settings()
		settings.ActiveProfileID = p.ID
		_ = s.store.SaveSettings(settings)
		if s.mobile != nil || s.Status().CoreState == "running" {
			if err := s.RestartWorker(); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Supervisor) handleProfilesImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Name            string `json:"name"`
		URL             string `json:"url"`
		RawConfig       string `json:"rawConfig"`
		Format          string `json:"format"`
		InjectTailscale *bool  `json:"injectTailscale"`
		Activate        bool   `json:"activate"`
		UserAgent       string `json:"userAgent"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	injectTS := true
	if req.InjectTailscale != nil {
		injectTS = *req.InjectTailscale
	}

	var p model.Profile
	id := fmt.Sprintf("p%d", time.Now().UnixMilli())
	subURL := strings.TrimSpace(req.URL)
	rawCfg := strings.TrimSpace(req.RawConfig)

	if strings.HasPrefix(strings.ToLower(subURL), "http://") || strings.HasPrefix(strings.ToLower(subURL), "https://") {
		fetched, format, nodes, used, total, expire, err := FetchSubscription(r.Context(), subURL, req.UserAgent)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			if u, parseErr := url.Parse(subURL); parseErr == nil && u.Hostname() != "" {
				name = strings.Split(strings.TrimPrefix(u.Hostname(), "www."), ".")[0]
			}
		}
		if name == "" {
			name = "远程订阅"
		}
		p = model.Profile{
			ID:              id,
			Name:            name,
			Kind:            "remote",
			URL:             subURL,
			Used:            used,
			Total:           total,
			Expire:          expire,
			Updated:         time.Now().UnixMilli(),
			Nodes:           nodes,
			Format:          format,
			AutoUpdate:      24,
			UserAgent:       firstStr(req.UserAgent, "clash-verge/v2.0.3"),
			InjectTailscale: injectTS,
			RawConfig:       fetched,
		}
	} else {
		input := firstStr(rawCfg, subURL)
		if input == "" {
			writeErr(w, http.StatusBadRequest, "订阅链接或配置内容不能为空")
			return
		}
		format := firstStr(req.Format, "Clash")
		if strings.HasPrefix(input, "{") {
			format = "sing-box"
		}
		nodes := 1
		if format == "Clash" {
			if _, _, _, n, err := converter.ConvertClashToComponents(input, ""); err == nil {
				nodes = n
			}
		} else {
			var parsed map[string]any
			if json.Unmarshal([]byte(input), &parsed) == nil {
				if obs, ok := parsed["outbounds"].([]any); ok && len(obs) > 0 {
					nodes = len(obs)
				}
			}
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			if idx := strings.Index(input, "#"); idx >= 0 && strings.Contains(input, "://") {
				if dec, err := url.QueryUnescape(strings.TrimSpace(input[idx+1:])); err == nil && dec != "" {
					name = dec
				}
			}
		}
		if name == "" {
			name = fmt.Sprintf("本地配置 %d", len(s.store.Profiles())+1)
		}
		p = model.Profile{
			ID:              id,
			Name:            name,
			Kind:            "local",
			Updated:         time.Now().UnixMilli(),
			Nodes:           nodes,
			Format:          format,
			InjectTailscale: injectTS,
			RawConfig:       input,
		}
	}

	// Validate compilation before persisting.
	if _, _, err := converter.Compile(p, s.store.Settings(), s.store.Tailscale(), s.store.DataDir()); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("配置校验失败: %v", err))
		return
	}

	if err := s.store.UpsertProfile(p); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if req.Activate {
		settings := s.store.Settings()
		settings.ActiveProfileID = p.ID
		_ = s.store.SaveSettings(settings)
		if s.mobile != nil || s.Status().CoreState == "running" {
			if err := s.RestartWorker(); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}

	writeJSON(w, http.StatusOK, p)
}

func (s *Supervisor) handleProfileByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/profiles/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeErr(w, http.StatusNotFound, "missing profile id")
		return
	}
	id := parts[0]
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}

	p, ok := s.store.Profile(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "profile not found")
		return
	}

	switch {
	case action == "compiled" && r.Method == http.MethodGet:
		raw, _, err := converter.Compile(p, s.store.Settings(), s.store.Tailscale(), s.store.DataDir())
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)

	case action == "activate" && r.Method == http.MethodPost:
		settings := s.store.Settings()
		settings.ActiveProfileID = id
		if err := s.store.SaveSettings(settings); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if s.mobile != nil || s.Status().CoreState == "running" {
			if err := s.RestartWorker(); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"activeProfileId": id, "status": s.Status()})

	case action == "update" && r.Method == http.MethodPost:
		if p.Kind != "remote" || strings.TrimSpace(p.URL) == "" {
			writeJSON(w, http.StatusOK, p)
			return
		}
		fetched, format, nodes, used, total, expire, err := FetchSubscription(r.Context(), p.URL, p.UserAgent)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		p.RawConfig = fetched
		p.Format = format
		p.Nodes = nodes
		if total > 0 {
			p.Used = used
			p.Total = total
		}
		if expire > 0 {
			p.Expire = expire
		}
		p.Updated = time.Now().UnixMilli()
		if err := s.store.UpsertProfile(p); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if s.store.Settings().ActiveProfileID == id && s.Status().CoreState == "running" {
			_ = s.RestartWorker()
		}
		writeJSON(w, http.StatusOK, p)

	case action == "" && r.Method == http.MethodPut:
		var patch model.Profile
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p.Name = firstStr(patch.Name, p.Name)
		if patch.URL != "" {
			p.URL = patch.URL
		}
		p.AutoUpdate = patch.AutoUpdate
		if patch.UserAgent != "" {
			p.UserAgent = patch.UserAgent
		}
		p.InjectTailscale = patch.InjectTailscale
		if patch.RawConfig != "" {
			p.RawConfig = patch.RawConfig
		}
		p.Updated = time.Now().UnixMilli()

		if _, _, err := converter.Compile(p, s.store.Settings(), s.store.Tailscale(), s.store.DataDir()); err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("配置编译失败: %v", err))
			return
		}
		if err := s.store.UpsertProfile(p); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if s.store.Settings().ActiveProfileID == id && s.Status().CoreState == "running" {
			if err := s.RestartWorker(); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		writeJSON(w, http.StatusOK, p)

	case action == "" && r.Method == http.MethodDelete:
		if err := s.store.DeleteProfile(id); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "activeProfileId": s.store.Settings().ActiveProfileID})

	default:
		writeErr(w, http.StatusNotFound, "unknown profile operation")
	}
}

func (s *Supervisor) handleTailscaleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.fetchWorkerTailscale())
}

func (s *Supervisor) handleTailscaleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPatch {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	prev := s.store.Tailscale()
	var patch map[string]any
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	rawPrev, _ := json.Marshal(prev)
	var merged map[string]any
	_ = json.Unmarshal(rawPrev, &merged)
	for k, v := range patch {
		merged[k] = v
	}
	rawNext, _ := json.Marshal(merged)
	var next model.TailscaleConfig
	if err := json.Unmarshal(rawNext, &next); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := worker.CheckTransport(next, s.mobile != nil); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if prev.PinnedExitID != "" && next.PinnedExitID != "" && (next.ExitNode != prev.ExitNode || next.ControlURL != prev.ControlURL) {
		writeErr(w, http.StatusBadRequest, "请先解除出口中继绑定，再切换出口或控制面")
		return
	}
	if next.PinnedExitID != "" && (next.PinnedExitID != prev.PinnedExitID || next.ExitRelayID != prev.ExitRelayID) {
		status := s.fetchWorkerTailscale()
		exit, ok := status.ResolveExitPeer(next.ExitNode)
		relays := 0
		for _, p := range status.Peers {
			if p.StableID == next.ExitRelayID && !p.Self && (status.Self == nil || p.StableID != status.Self.StableID) {
				relays++
			}
		}
		if !ok || exit.StableID != next.PinnedExitID || relays != 1 || next.ControlURL != prev.ControlURL {
			writeErr(w, http.StatusBadRequest, "请重新选择当前网络的出口和中继节点")
			return
		}
		next.ExitNode = exit.IP
	} else if _, changed := patch["exitNode"]; changed && next.ExitNode != "" && next.PinnedExitID == "" {
		peer, ok := s.fetchWorkerTailscale().ResolveExitPeer(strings.TrimSpace(next.ExitNode))
		if !ok {
			writeErr(w, http.StatusBadRequest, "unknown or ambiguous Tailscale exit peer")
			return
		}
		next.ExitNode = peer.IP
	}
	// Do not save preferences while a worker is already reading its startup
	// snapshot. Use lifecycle state, not a transient IPC health probe.
	s.mu.Lock()
	if s.starting || s.store.Tailscale() != prev {
		s.mu.Unlock()
		writeErr(w, http.StatusConflict, "worker or Tailscale configuration changed; retry")
		return
	}
	err := s.store.SaveTailscale(next)
	running := s.coreState == "running"
	s.mu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	withoutExitChange := next
	withoutExitChange.ExitNode = prev.ExitNode
	onlyExitNodeChanged := withoutExitChange == prev && next.ExitNode != prev.ExitNode
	if onlyExitNodeChanged && prev.Enabled && running {
		body, _ := json.Marshal(map[string]string{"exitNode": next.ExitNode})
		resp, err := s.httpCli.Post("http://"+s.ipcAddr+"/internal/tailscale/exit-node", "application/json", bytes.NewReader(body))
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				writeJSON(w, http.StatusOK, s.fetchWorkerTailscale())
				return
			}
		}
	}

	if running && next != prev {
		if err := s.RestartWorker(); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, s.fetchWorkerTailscale())
}

func (s *Supervisor) handleTailscalePing(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, msg string) {
		writeJSON(w, status, model.TailscalePingResult{Path: "unknown", Error: msg})
	}
	if r.Method != http.MethodPost {
		fail(http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://"+s.ipcAddr+"/internal/tailscale/ping", bytes.NewReader(body))
	if err != nil {
		fail(http.StatusInternalServerError, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	cli := &http.Client{Transport: s.httpCli.Transport, Timeout: 8 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		fail(http.StatusBadGateway, err.Error())
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func openInBrowser(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", rawURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	default:
		cmd = exec.Command("xdg-open", rawURL)
	}
	return cmd.Start() == nil
}

func (s *Supervisor) handleTailscaleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	st := s.fetchWorkerTailscale()
	if st.BackendState == "Running" {
		writeJSON(w, http.StatusOK, map[string]any{"alreadyLoggedIn": true, "status": st})
		return
	}
	authURL := strings.TrimSpace(st.AuthURL)
	if authURL == "" {
		// Stale/invalid auth_key in profile prevents interactive AuthURL generation; switch to interactive login.
		cfg := s.store.Tailscale()
		cfg.Enabled = true
		cfg.ForceInteractive = true
		cfg.AuthKey = ""
		if err := s.store.SaveTailscale(cfg); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := s.RestartWorker(); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			st = s.fetchWorkerTailscale()
			if st.AuthURL != "" || st.BackendState == "Running" {
				authURL = strings.TrimSpace(st.AuthURL)
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	opened := false
	if authURL != "" {
		opened = openInBrowser(authURL)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authUrl": authURL,
		"opened":  opened,
		"status":  st,
	})
}

func (s *Supervisor) handleTailscaleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	resp, err := s.httpCli.Post("http://"+s.ipcAddr+"/internal/tailscale/logout", "application/json", nil)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Supervisor) handleRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": s.Rules()})
}

func (s *Supervisor) handleRulesMatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Query string `json:"query"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res := converter.MatchRule(s.Rules(), req.Query, nil)
	if res == nil {
		writeErr(w, http.StatusNotFound, "no rule matched")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Supervisor) handleClashProxy(w http.ResponseWriter, r *http.Request) {
	apiPort := s.store.Settings().ApiPort
	if apiPort <= 0 {
		apiPort = 9090
	}
	target, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", apiPort))
	proxy := httputil.NewSingleHostReverseProxy(target)
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		trimmed := strings.TrimPrefix(req.URL.Path, "/api/v1/clash")
		if trimmed == "" {
			trimmed = "/"
		}
		req.URL.Path = trimmed
		req.Host = target.Host
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		resp.Header.Del("Access-Control-Allow-Origin")
		resp.Header.Del("Access-Control-Allow-Methods")
		resp.Header.Del("Access-Control-Allow-Headers")
		resp.Header.Del("Access-Control-Allow-Credentials")
		return nil
	}
	proxy.ErrorHandler = func(rw http.ResponseWriter, _ *http.Request, err error) {
		writeErr(rw, http.StatusBadGateway, fmt.Sprintf("clash api unavailable: %v", err))
	}
	proxy.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func countProfileNodes(raw, format string) int {
	if format == "Clash" {
		if _, _, _, n, err := converter.ConvertClashToComponents(raw, ""); err == nil && n > 0 {
			return n
		}
		return 1
	}
	var parsed map[string]any
	if json.Unmarshal([]byte(raw), &parsed) == nil {
		count := 0
		if eps, ok := parsed["endpoints"].([]any); ok {
			count += len(eps)
		}
		if obs, ok := parsed["outbounds"].([]any); ok {
			count += len(obs)
		}
		if count > 0 {
			return count
		}
	}
	return 1
}

func firstStr(xs ...string) string {
	for _, s := range xs {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
