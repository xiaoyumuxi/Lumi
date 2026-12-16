// Package appupdate downloads, cryptographically verifies, and applies
// in-place desktop updates for Lumi without requiring the original installer.
package appupdate

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"nexa-core/internal/updatesig"
)

// RestartExitCode tells the desktop launcher that nexa-core exited
// intentionally to complete an in-place update (do not show an error dialog).
const RestartExitCode = 42

type Result struct {
	Version         string `json:"version"`
	Mode            string `json:"mode"` // "delta" or "full"
	DownloadedBytes int64  `json:"downloadedBytes"`
	FullBytes       int64  `json:"fullBytes"`
	Restarting      bool   `json:"restarting"`
}

var (
	ErrVersion     = errors.New("invalid update versions")
	ErrBusy        = errors.New("update in progress")
	ErrUnsupported = errors.New("in-place update not supported in this runtime")
	ErrPermission  = errors.New("install directory is not writable")
	updateLock     sync.Mutex
)

// Platform returns the release platform identifier for desktop auto-updates.
func Platform(goos, arch string) string {
	switch goos + "/" + arch {
	case "darwin/arm64":
		return "macOS-arm64"
	case "windows/amd64":
		return "Windows-x64"
	default:
		return ""
	}
}

// Apply downloads the signed manifest for version `to`, stages a verified app
// tree (using an incremental delta against the installed files when possible,
// otherwise falling back to the full update archive), and hands off swap &
// restart to a detached helper process.
func Apply(ctx context.Context, from, to string) (Result, error) {
	plat := Platform(runtime.GOOS, runtime.GOARCH)
	if plat == "" {
		return Result{}, ErrUnsupported
	}
	exe, err := os.Executable()
	if err != nil {
		return Result{}, ErrUnsupported
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	appDir, err := detectAppRoot(exe, runtime.GOOS)
	if err != nil {
		return Result{}, err
	}
	return applyUpdate(ctx, appDir, plat, from, to, github{http.DefaultTransport}, updatesig.Verify, platformHandoff)
}

func detectAppRoot(exe, goos string) (string, error) {
	switch goos {
	case "darwin":
		// Expected layout: <parent>/Lumi.app/Contents/MacOS/nexa-core
		macOSDir := filepath.Dir(exe)
		contentsDir := filepath.Dir(macOSDir)
		appDir := filepath.Dir(contentsDir)
		if filepath.Base(macOSDir) != "MacOS" || filepath.Base(contentsDir) != "Contents" ||
			!strings.HasSuffix(appDir, ".app") {
			return "", ErrUnsupported
		}
		if strings.HasPrefix(filepath.ToSlash(appDir), "/Volumes/") {
			return "", ErrPermission
		}
		if strings.Contains(appDir, "/AppTranslocation/") {
			return resolveTranslocatedApp(appDir)
		}
		return appDir, nil
	case "windows":
		// Expected layout: <appDir>\nexa-core.exe alongside Lumi.exe and ui\Lumi.exe
		appDir := filepath.Dir(exe)
		if _, err := os.Stat(filepath.Join(appDir, "Lumi.exe")); err != nil {
			return "", ErrUnsupported
		}
		if _, err := os.Stat(filepath.Join(appDir, "ui", "Lumi.exe")); err != nil {
			return "", ErrUnsupported
		}
		return appDir, nil
	default:
		return "", ErrUnsupported
	}
}

type verifierFunc func([]byte) (*updatesig.Manifest, error)
type handoffFunc func(appDir, stageDir string) error

func applyUpdate(
	ctx context.Context,
	appDir, platform, from, to string,
	gh github,
	verify verifierFunc,
	handoff handoffFunc,
) (Result, error) {
	if _, ok := updatesig.ParseVersion(to); !ok {
		return Result{}, ErrVersion
	}
	if from != "" {
		cmp, ok := updatesig.CompareVersions(from, to)
		if !ok || cmp >= 0 {
			return Result{}, ErrVersion
		}
	}
	if platform == "" || !filepath.IsAbs(appDir) {
		return Result{}, ErrUnsupported
	}
	if !updateLock.TryLock() {
		return Result{}, ErrBusy
	}
	defer updateLock.Unlock()

	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	parentDir := filepath.Dir(appDir)
	stageDir, err := makeSiblingTempDir(parentDir, ".Lumi-update-")
	if err != nil {
		return Result{}, ErrPermission
	}
	keepStage := false
	defer func() {
		if !keepStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	rel, err := gh.metadata(ctx, to)
	if err != nil {
		return Result{}, err
	}
	manifestName := fmt.Sprintf("Lumi-%s-%s.update.json", to, platform)
	manifestAsset, err := rel.find(manifestName)
	if err != nil || manifestAsset.Size > updatesig.MaxEnvelope {
		return Result{}, errRelease
	}
	var envBuf bytes.Buffer
	if err := gh.download(ctx, to, manifestAsset, &envBuf); err != nil {
		return Result{}, err
	}
	manifest, err := verify(envBuf.Bytes())
	if err != nil || manifest.Version != to || manifest.Platform != platform {
		return Result{}, errRelease
	}

	dlDir, err := os.MkdirTemp("", "lumi-update-dl-*")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(dlDir)

	var downloaded int64
	mode := "full"

	// Attempt delta update against currently installed files when eligible.
	if d := manifest.Delta; d != nil && (from == "" || d.From == from) && canUseDelta(appDir, d) {
		if deltaAsset, err := rel.find(d.Name); err == nil &&
			deltaAsset.Size == d.Size && deltaAsset.Digest == "sha256:"+d.SHA256 {
			zipPath := filepath.Join(dlDir, d.Name)
			if err := downloadToFile(ctx, gh, to, deltaAsset, zipPath); err == nil {
				if err := stageFromZip(ctx, stageDir, appDir, zipPath, manifest, true); err == nil {
					mode = "delta"
					downloaded = d.Size
				} else {
					// Installed tree differed from expected unchanged files; clean and fall back to full.
					_ = clearDir(stageDir)
				}
			}
		}
	}

	if mode == "full" {
		fullAsset, err := rel.find(manifest.Full.Name)
		if err != nil || fullAsset.Size != manifest.Full.Size || fullAsset.Digest != "sha256:"+manifest.Full.SHA256 {
			return Result{}, errRelease
		}
		zipPath := filepath.Join(dlDir, manifest.Full.Name)
		if err := downloadToFile(ctx, gh, to, fullAsset, zipPath); err != nil {
			return Result{}, err
		}
		if err := stageFromZip(ctx, stageDir, "", zipPath, manifest, false); err != nil {
			return Result{}, err
		}
		downloaded = manifest.Full.Size
	}

	if err := handoff(appDir, stageDir); err != nil {
		return Result{}, err
	}
	keepStage = true
	return Result{
		Version:         to,
		Mode:            mode,
		DownloadedBytes: downloaded,
		FullBytes:       manifest.Full.Size,
		Restarting:      true,
	}, nil
}

func makeSiblingTempDir(parent, prefix string) (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	dir := filepath.Join(parent, prefix+hex.EncodeToString(rnd[:]))
	if err := os.Mkdir(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

func clearDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func downloadToFile(ctx context.Context, gh github, version string, a asset, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	err = gh.download(ctx, version, a, f)
	closeErr := f.Close()
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	return closeErr
}

func fileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func canUseDelta(appDir string, d *updatesig.Delta) bool {
	for relPath, wantSHA := range d.Bases {
		gotSHA, _, err := fileSHA256(filepath.Join(appDir, filepath.FromSlash(relPath)))
		if err != nil || gotSHA != wantSHA {
			return false
		}
	}
	return true
}

func stageFromZip(ctx context.Context, stageDir, appDir, zipPath string, m *updatesig.Manifest, isDelta bool) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return errRelease
	}
	defer zr.Close()

	entries := make(map[string]*zip.File, len(zr.File))
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		if zf.Mode()&os.ModeSymlink != 0 || !updatesig.ValidPath(zf.Name) {
			return errRelease
		}
		if _, dup := entries[zf.Name]; dup {
			return errRelease
		}
		entries[zf.Name] = zf
	}

	for _, f := range m.Files {
		if err := ctx.Err(); err != nil {
			return err
		}
		dstPath := filepath.Join(stageDir, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return err
		}

		if isDelta {
			if baseSHA, patched := m.Delta.Bases[f.Path]; patched {
				zf, ok := entries[f.Path+".bsdiff"]
				if !ok {
					return errRelease
				}
				srcPath := filepath.Join(appDir, filepath.FromSlash(f.Path))
				if err := patchFile(ctx, srcPath, baseSHA, zf, dstPath, f); err != nil {
					return err
				}
			} else if zf, ok := entries[f.Path]; ok {
				if err := extractAndVerify(ctx, zf, dstPath, f); err != nil {
					return err
				}
			} else {
				srcPath := filepath.Join(appDir, filepath.FromSlash(f.Path))
				if err := copyAndVerify(ctx, srcPath, dstPath, f); err != nil {
					return err
				}
			}
		} else {
			zf, ok := entries[f.Path]
			if !ok {
				return errRelease
			}
			if err := extractAndVerify(ctx, zf, dstPath, f); err != nil {
				return err
			}
		}

		if err := os.Chmod(dstPath, os.FileMode(f.Mode)); err != nil {
			return err
		}
	}
	return nil
}

func extractAndVerify(ctx context.Context, zf *zip.File, dstPath string, want updatesig.File) error {
	rc, err := zf.Open()
	if err != nil {
		return errRelease
	}
	defer rc.Close()

	return writeVerified(ctx, rc, dstPath, want)
}

func copyAndVerify(ctx context.Context, srcPath, dstPath string, want updatesig.File) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	return writeVerified(ctx, src, dstPath, want)
}

func writeVerified(ctx context.Context, r io.Reader, dstPath string, want updatesig.File) error {
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(want.Mode))
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(h, out), io.LimitReader(contextReader{ctx, r}, want.Size+1))
	closeErr := out.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if n != want.Size || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
		return errRelease
	}
	return nil
}

func patchFile(ctx context.Context, srcPath, baseSHA string, patchEntry *zip.File, dstPath string, want updatesig.File) error {
	oldFile, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer oldFile.Close()
	hOld := sha256.New()
	oldSize, err := io.Copy(hOld, io.LimitReader(contextReader{ctx, oldFile}, maxAsset+1))
	if err != nil || oldSize <= 0 || oldSize > maxAsset || hex.EncodeToString(hOld.Sum(nil)) != baseSHA {
		return errRelease
	}

	patchTmp, err := os.CreateTemp("", "lumi-patch-*")
	if err != nil {
		return err
	}
	patchTmpName := patchTmp.Name()
	defer os.Remove(patchTmpName)
	defer patchTmp.Close()

	prc, err := patchEntry.Open()
	if err != nil {
		return errRelease
	}
	patchSize, err := io.Copy(patchTmp, io.LimitReader(contextReader{ctx, prc}, maxAsset+1))
	_ = prc.Close()
	if err != nil || patchSize <= 0 || patchSize > maxAsset {
		return errRelease
	}

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(want.Mode))
	if err != nil {
		return err
	}
	hNew := sha256.New()
	err = apply(ctx, io.MultiWriter(hNew, out), oldFile, patchTmp, oldSize, patchSize, want.Size)
	closeErr := out.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if hex.EncodeToString(hNew.Sum(nil)) != want.SHA256 {
		return errRelease
	}
	return nil
}

// swapDirectories atomically replaces targetDir with stageDir, rolling back on failure.
func swapDirectories(targetDir, stageDir string) error {
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	backupDir := filepath.Join(filepath.Dir(targetDir), ".Lumi-backup-"+hex.EncodeToString(rnd[:]))
	if err := os.Rename(targetDir, backupDir); err != nil {
		return err
	}
	if err := os.Rename(stageDir, targetDir); err != nil {
		_ = os.Rename(backupDir, targetDir)
		return err
	}
	_ = os.RemoveAll(backupDir)
	return nil
}
