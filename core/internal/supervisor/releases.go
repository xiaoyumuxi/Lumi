package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
)

type githubRelease struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	Prerelease  bool   `json:"prerelease"`
	Draft       bool   `json:"draft"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
}

type coreReleaseInfo struct {
	Engine        string `json:"engine"`
	Current       string `json:"current"`
	Channel       string `json:"channel"`
	TargetVersion string `json:"targetVersion"`
	LatestRelease string `json:"latestRelease"`
	LatestBeta    string `json:"latestBeta"`
	HasUpdate     bool   `json:"hasUpdate"`
	HTMLURL       string `json:"htmlUrl"`
	PublishedAt   string `json:"publishedAt"`
}

func isBetaTag(tag string, prerelease bool) bool {
	if prerelease {
		return true
	}
	lower := strings.ToLower(tag)
	return strings.Contains(lower, "beta") || strings.Contains(lower, "alpha") || strings.Contains(lower, "rc")
}

func normalizeVer(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

func (s *Supervisor) handleCoreReleases(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	channel := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("channel")))
	if channel != "beta" {
		channel = "release"
	}

	settings := s.store.Settings()
	engine := settings.Engine
	if engine == "" {
		engine = "sing-box"
	}
	repo := "SagerNet/sing-box"
	current := normalizeVer(C.Version)
	if engine == "mihomo" {
		repo = "MetaCubeX/mihomo"
	}

	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases?per_page=20", repo)
	rels, err := s.fetchGitHubReleases(r.Context(), apiURL, settings.MixedPort)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("检查上游版本失败: %v", err))
		return
	}

	var latestRel, latestBeta *githubRelease
	for i := range rels {
		rel := &rels[i]
		if rel.Draft || rel.TagName == "" {
			continue
		}
		if isBetaTag(rel.TagName, rel.Prerelease) {
			if latestBeta == nil {
				latestBeta = rel
			}
		} else {
			if latestRel == nil {
				latestRel = rel
			}
		}
		if latestRel != nil && latestBeta != nil {
			break
		}
	}

	chosen := latestRel
	if channel == "beta" && latestBeta != nil {
		chosen = latestBeta
	}
	if chosen == nil {
		chosen = latestBeta
	}

	out := coreReleaseInfo{
		Engine:  engine,
		Current: current,
		Channel: channel,
	}
	if latestRel != nil {
		out.LatestRelease = normalizeVer(latestRel.TagName)
	}
	if latestBeta != nil {
		out.LatestBeta = normalizeVer(latestBeta.TagName)
	}
	if chosen != nil {
		out.TargetVersion = normalizeVer(chosen.TagName)
		out.HTMLURL = chosen.HTMLURL
		out.PublishedAt = chosen.PublishedAt
		out.HasUpdate = out.TargetVersion != "" && out.TargetVersion != current
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Supervisor) fetchGitHubReleases(ctx context.Context, apiURL string, mixedPort int) ([]githubRelease, error) {
	doFetch := func(proxyURL *url.URL) ([]githubRelease, error) {
		reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		tr := &http.Transport{}
		if proxyURL != nil {
			tr.Proxy = http.ProxyURL(proxyURL)
		}
		cli := &http.Client{Transport: tr}
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, apiURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "nexa-core/0.1.0")
		resp, err := cli.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GitHub API HTTP %d", resp.StatusCode)
		}
		var rels []githubRelease
		if err := json.NewDecoder(resp.Body).Decode(&rels); err != nil {
			return nil, err
		}
		return rels, nil
	}

	// Prefer local proxy if running, then fall back to direct.
	if mixedPort > 0 && s.Status().CoreState == "running" {
		if pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort)); err == nil {
			if rels, err := doFetch(pu); err == nil {
				return rels, nil
			}
		}
	}
	return doFetch(nil)
}
