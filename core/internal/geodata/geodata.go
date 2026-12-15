// Package geodata manages local sing-box SRS rule-set files (geoip / geosite).
package geodata

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

type Source struct {
	Tag   string
	Label string
	URL   string
}

type Item struct {
	Tag       string `json:"tag"`
	Label     string `json:"label"`
	Installed bool   `json:"installed"`
	Size      int64  `json:"size"`
	UpdatedAt int64  `json:"updatedAt"`
}

const maxSRSBytes = 32 << 20

// Catalog lists the official sing-box rule-set SRS databases managed by Lumi.
var Catalog = []Source{
	{
		Tag:   "geoip-cn",
		Label: "GeoIP CN",
		URL:   "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
	},
	{
		Tag:   "geosite-cn",
		Label: "GeoSite CN",
		URL:   "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
	},
	{
		Tag:   "geosite-geolocation-!cn",
		Label: "GeoSite 非中国",
		URL:   "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
	},
	{
		Tag:   "geosite-private",
		Label: "GeoSite 私有网络",
		URL:   "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-private.srs",
	},
	{
		Tag:   "geosite-category-ads-all",
		Label: "GeoSite 广告拦截",
		URL:   "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
	},
}

func Dir(dataDir string) string {
	return filepath.Join(dataDir, "geo")
}

// RuleSetPath returns the local .srs path if it exists and is non-empty.
func RuleSetPath(dataDir, tag string) (string, bool) {
	if dataDir == "" || tag == "" {
		return "", false
	}
	p := filepath.Join(Dir(dataDir), tag+".srs")
	info, err := os.Stat(p)
	if err != nil || info.IsDir() || info.Size() < 4 {
		return "", false
	}
	return p, true
}

// Status reports installation status and timestamps of all catalog rule-sets.
func Status(dataDir string) []Item {
	items := make([]Item, 0, len(Catalog))
	for _, src := range Catalog {
		item := Item{Tag: src.Tag, Label: src.Label}
		if p, ok := RuleSetPath(dataDir, src.Tag); ok {
			if info, err := os.Stat(p); err == nil {
				item.Installed = true
				item.Size = info.Size()
				item.UpdatedAt = info.ModTime().UnixMilli()
			}
		}
		items = append(items, item)
	}
	return items
}

// UpdateAll downloads all catalog .srs files atomically into <dataDir>/geo.
func UpdateAll(ctx context.Context, dataDir string, proxyPort int) ([]Item, error) {
	dir := Dir(dataDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create geo dir: %w", err)
	}
	for _, src := range Catalog {
		data, err := fetchSRS(ctx, src.URL, proxyPort)
		if err != nil {
			return Status(dataDir), fmt.Errorf("下载 %s 失败: %w", src.Tag, err)
		}
		// sing-box binary rule-set files start with magic bytes "SRS".
		if len(data) < 4 || !bytes.Equal(data[:3], []byte("SRS")) {
			return Status(dataDir), fmt.Errorf("%s 校验失败: 非有效 SRS 规则集", src.Tag)
		}
		dst := filepath.Join(dir, src.Tag+".srs")
		tmp := dst + ".tmp"
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			return Status(dataDir), err
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			return Status(dataDir), err
		}
	}
	return Status(dataDir), nil
}

func fetchSRS(ctx context.Context, rawURL string, proxyPort int) ([]byte, error) {
	doGet := func(proxyURL *url.URL) ([]byte, error) {
		reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		tr := &http.Transport{}
		if proxyURL != nil {
			tr.Proxy = http.ProxyURL(proxyURL)
		}
		cli := &http.Client{Transport: tr}
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "Lumi-GeoUpdater/1.0")
		resp, err := cli.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxSRSBytes+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxSRSBytes {
			return nil, fmt.Errorf("file too large")
		}
		return data, nil
	}

	if proxyPort > 0 {
		if pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPort)); err == nil {
			if data, err := doGet(pu); err == nil {
				return data, nil
			}
		}
	}
	return doGet(nil)
}
