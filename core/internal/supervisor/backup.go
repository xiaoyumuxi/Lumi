package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"nexa-core/internal/model"
)

const maxBackupBytes = 16 << 20

type BackupSnapshot struct {
	Schema     int                   `json:"schema"`
	App        string                `json:"app"`
	ExportedAt int64                 `json:"exportedAt"`
	Settings   model.Settings        `json:"settings"`
	Tailscale  model.TailscaleConfig `json:"tailscale"`
	Profiles   []model.Profile       `json:"profiles"`
}

func (s *Supervisor) buildBackupSnapshot() BackupSnapshot {
	st := s.store.Settings()
	st.WebDAV.Password = "" // never export credentials into backup files
	ts := s.store.Tailscale()
	ts.AuthKey = ""
	return BackupSnapshot{
		Schema:     1,
		App:        "Lumi",
		ExportedAt: time.Now().UnixMilli(),
		Settings:   st,
		Tailscale:  ts,
		Profiles:   s.store.Profiles(),
	}
}

func (s *Supervisor) restoreBackupSnapshot(snap BackupSnapshot) error {
	if snap.Schema != 1 || snap.App != "Lumi" {
		return fmt.Errorf("不支持的备份格式")
	}
	cur := s.store.Settings()
	next := snap.Settings
	next.Engine = "sing-box"
	if next.SystemProxyMode != "pac" {
		next.SystemProxyMode = "manual"
	}
	// Preserve existing WebDAV password if the backup omitted it.
	if next.WebDAV.Password == "" && next.WebDAV.URL == cur.WebDAV.URL && next.WebDAV.Username == cur.WebDAV.Username {
		next.WebDAV.Password = cur.WebDAV.Password
	}
	for _, p := range snap.Profiles {
		if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.RawConfig) == "" {
			continue
		}
		if err := s.store.UpsertProfile(p); err != nil {
			return fmt.Errorf("恢复订阅 %s 失败: %w", p.Name, err)
		}
	}
	if err := s.store.SaveSettings(next); err != nil {
		return fmt.Errorf("恢复设置失败: %w", err)
	}
	ts := snap.Tailscale
	ts.AuthKey = ""
	if err := s.store.SaveTailscale(ts); err != nil {
		return fmt.Errorf("恢复 Tailscale 配置失败: %w", err)
	}
	if s.Status().CoreState == "running" {
		_ = s.RestartWorker()
	}
	return nil
}

func (s *Supervisor) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, s.buildBackupSnapshot())
}

func (s *Supervisor) handleBackupImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var snap BackupSnapshot
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBackupBytes)).Decode(&snap); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("解析备份文件失败: %v", err))
		return
	}
	if err := s.restoreBackupSnapshot(snap); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"profiles": len(snap.Profiles),
	})
}

type webdavRequest struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
	Path     string `json:"path"`
}

func (s *Supervisor) resolveWebDAV(r *http.Request) (string, string, string, error) {
	var req webdavRequest
	_ = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req)
	saved := s.store.Settings().WebDAV
	baseURL := strings.TrimSpace(req.URL)
	if baseURL == "" {
		baseURL = strings.TrimSpace(saved.URL)
	}
	user := strings.TrimSpace(req.Username)
	if user == "" {
		user = strings.TrimSpace(saved.Username)
	}
	pass := req.Password
	if pass == "" {
		pass = saved.Password
	}
	relPath := strings.TrimSpace(req.Path)
	if relPath == "" {
		relPath = strings.TrimSpace(saved.Path)
	}
	if relPath == "" {
		relPath = "lumi-backup.json"
	}
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", "", fmt.Errorf("请输入有效的 WebDAV 地址（http:// 或 https://）")
	}
	relPath = strings.TrimLeft(relPath, "/")
	if strings.Contains(relPath, "..") {
		return "", "", "", fmt.Errorf("备份文件名不合法")
	}
	fullURL := strings.TrimRight(baseURL, "/") + "/" + relPath
	return fullURL, user, pass, nil
}

func (s *Supervisor) webdavClient(ctx context.Context) (*http.Client, context.CancelFunc) {
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	_ = reqCtx
	return &http.Client{Timeout: 20 * time.Second}, cancel
}

func (s *Supervisor) handleWebDAVTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	targetURL, user, pass, err := s.resolveWebDAV(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, _ := url.Parse(targetURL)
	baseURL := fmt.Sprintf("%s://%s%s", u.Scheme, u.Host, strings.TrimSuffix(u.Path, "/"+strings.Split(u.Path, "/")[len(strings.Split(u.Path, "/"))-1]))
	if baseURL == "" {
		baseURL = targetURL
	}
	cli, cancel := s.webdavClient(r.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(r.Context(), "PROPFIND", baseURL, nil)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Header.Set("Depth", "0")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := cli.Do(req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("连接 WebDAV 失败: %v", err))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		writeErr(w, http.StatusUnauthorized, fmt.Sprintf("WebDAV 认证失败（HTTP %d）", resp.StatusCode))
		return
	}
	if resp.StatusCode >= 400 && resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusNotFound {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("WebDAV 响应异常（HTTP %d）", resp.StatusCode))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": resp.StatusCode})
}

func (s *Supervisor) handleWebDAVUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	targetURL, user, pass, err := s.resolveWebDAV(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	payload, err := json.MarshalIndent(s.buildBackupSnapshot(), "", "  ")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cli, cancel := s.webdavClient(r.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPut, targetURL, bytes.NewReader(payload))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := cli.Do(req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("上传 WebDAV 失败: %v", err))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("WebDAV 上传失败（HTTP %d）", resp.StatusCode))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "bytes": len(payload)})
}

func (s *Supervisor) handleWebDAVDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	targetURL, user, pass, err := s.resolveWebDAV(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cli, cancel := s.webdavClient(r.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, targetURL, nil)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := cli.Do(req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("下载 WebDAV 备份失败: %v", err))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("WebDAV 下载失败（HTTP %d）", resp.StatusCode))
		return
	}
	var snap BackupSnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBackupBytes)).Decode(&snap); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("解析云端备份失败: %v", err))
		return
	}
	if err := s.restoreBackupSnapshot(snap); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"profiles": len(snap.Profiles),
	})
}
