package appupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"nexa-core/internal/updatesig"
)

// AndroidPlatform is the release asset suffix of the Android APK.
const AndroidPlatform = "Android-arm64"

// StageAndroid downloads the official APK for version `to` into dst, preferring
// the release's BSDIFF40 patch against the installed APK and falling back to
// the full APK. The result is checked against the release asset digest; the
// package installer then enforces signature continuity and versionCode.
func StageAndroid(ctx context.Context, installedAPK, dst, from, to string) (Result, error) {
	return stageAndroid(ctx, github{http.DefaultTransport}, installedAPK, dst, from, to)
}

func stageAndroid(ctx context.Context, gh github, installedAPK, dst, from, to string) (Result, error) {
	if _, ok := updatesig.ParseVersion(to); !ok {
		return Result{}, ErrVersion
	}
	if cmp, ok := updatesig.CompareVersions(from, to); !ok || cmp >= 0 {
		return Result{}, ErrVersion
	}
	if !filepath.IsAbs(installedAPK) || !filepath.IsAbs(dst) {
		return Result{}, ErrUnsupported
	}
	if !updateLock.TryLock() {
		return Result{}, ErrBusy
	}
	defer updateLock.Unlock()

	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Result{}, ErrPermission
	}
	rel, err := gh.metadata(ctx, to)
	if err != nil {
		return Result{}, err
	}
	full, err := rel.find(fmt.Sprintf("Lumi-%s-%s.apk", to, AndroidPlatform))
	if err != nil {
		return Result{}, err
	}
	part := dst + ".part"
	defer os.Remove(part)

	result := Result{Version: to, Mode: "full", DownloadedBytes: full.Size, FullBytes: full.Size}
	patchName := fmt.Sprintf("Lumi-%s-%s.apk.from-%s.bsdiff", to, AndroidPlatform, from)
	// Match the UI: a patch must save strictly more than 10%.
	if patch, err := rel.find(patchName); err == nil && full.Size-patch.Size > full.Size/10 {
		if err := patchAPK(ctx, gh, to, installedAPK, patch, full, part); err == nil {
			result.Mode, result.DownloadedBytes = "delta", patch.Size
		} else if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
	}
	if result.Mode == "full" {
		if err := downloadToFile(ctx, gh, to, full, part); err != nil {
			return Result{}, err
		}
	}
	if err := os.Rename(part, dst); err != nil {
		return Result{}, err
	}
	return result, nil
}

// patchAPK rebuilds the new APK from the installed one. A modified or
// different installed APK yields a digest mismatch, and the caller falls back.
func patchAPK(ctx context.Context, gh github, version, installedAPK string, patch, full asset, out string) error {
	patchPath := out + ".bsdiff"
	defer os.Remove(patchPath)
	if err := downloadToFile(ctx, gh, version, patch, patchPath); err != nil {
		return err
	}
	old, err := os.Open(installedAPK)
	if err != nil {
		return err
	}
	defer old.Close()
	info, err := old.Stat()
	if err != nil {
		return err
	}
	pf, err := os.Open(patchPath)
	if err != nil {
		return err
	}
	defer pf.Close()

	dst, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	err = apply(ctx, io.MultiWriter(dst, h), old, pf, info.Size(), patch.Size, full.Size)
	if closeErr := dst.Close(); err == nil {
		err = closeErr
	}
	if err == nil && "sha256:"+hex.EncodeToString(h.Sum(nil)) != full.Digest {
		err = errRelease
	}
	if err != nil {
		_ = os.Remove(out)
	}
	return err
}
