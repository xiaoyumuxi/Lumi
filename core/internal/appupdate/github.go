package appupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	repo        = "xiaoyumuxi/Lumi-release"
	tagAPI      = "https://api.github.com/repos/" + repo + "/releases/tags/v"
	downloadURL = "https://github.com/" + repo + "/releases/download/"
	maxMetadata = 2 << 20
	maxAsset    = 512 << 20
)

var errRelease = errors.New("unavailable or invalid release asset")

type asset struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
	URL    string `json:"browser_download_url"`
}

type release struct {
	Tag        string  `json:"tag_name"`
	Draft      *bool   `json:"draft"`
	Prerelease *bool   `json:"prerelease"`
	Assets     []asset `json:"assets"`
}

func (r release) find(name string) (asset, error) {
	var found asset
	for _, a := range r.Assets {
		if a.Name != name {
			continue
		}
		if found.Name != "" || a.State != "uploaded" || a.Size <= 0 || a.Size > maxAsset ||
			a.URL != downloadURL+r.Tag+"/"+name || !strings.HasPrefix(a.Digest, "sha256:") ||
			len(a.Digest) != len("sha256:")+2*sha256.Size {
			return asset{}, errRelease
		}
		if _, err := hex.DecodeString(a.Digest[len("sha256:"):]); err != nil {
			return asset{}, errRelease
		}
		found = a
	}
	if found.Name == "" {
		return asset{}, errRelease
	}
	return found, nil
}

type github struct{ transport http.RoundTripper }

func (g github) get(ctx context.Context, endpoint string, patch bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Lumi-Update-Check")
	req.Header.Set("Accept-Encoding", "identity")
	if !patch {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	client := http.Client{
		Transport: g.transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			// Only the canonical browser download may redirect once to GitHub's signed CDN URL.
			u := next.URL
			if !patch || len(via) != 1 || u.Scheme != "https" || u.Host != "release-assets.githubusercontent.com" ||
				u.User != nil || u.Fragment != "" || !strings.HasPrefix(u.Path, "/github-production-release-asset/") {
				return errRelease
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	encoding := resp.Header.Get("Content-Encoding")
	if resp.StatusCode != http.StatusOK || (encoding != "" && encoding != "identity") {
		resp.Body.Close()
		return nil, errRelease
	}
	return resp, nil
}

func (g github) metadata(ctx context.Context, version string) (release, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := g.get(ctx, tagAPI+version, false)
	if err != nil {
		return release{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadata+1))
	var r release
	if err != nil || len(data) > maxMetadata || json.Unmarshal(data, &r) != nil || r.Tag != "v"+version ||
		r.Draft == nil || *r.Draft || r.Prerelease == nil || *r.Prerelease {
		return release{}, errRelease
	}
	return r, nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Bound even chunked responses and files that grow while being read.
func (a asset) verify(ctx context.Context, src io.Reader, dst io.Writer) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(h, dst), io.LimitReader(contextReader{ctx, src}, a.Size+1))
	if err != nil || n != a.Size || "sha256:"+hex.EncodeToString(h.Sum(nil)) != a.Digest {
		return errRelease
	}
	return ctx.Err()
}

func (g github) download(ctx context.Context, version string, patch asset, dst io.Writer) error {
	resp, err := g.get(ctx, downloadURL+"v"+version+"/"+patch.Name, true)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.ContentLength >= 0 && resp.ContentLength != patch.Size {
		return errRelease
	}
	return patch.verify(ctx, resp.Body, dst)
}
