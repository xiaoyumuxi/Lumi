// Package appupdate prepares a verified installer in Downloads. It never runs it.
package appupdate

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Result struct {
	Installer       string `json:"installer"`
	DownloadedBytes int64  `json:"downloadedBytes"`
	FullBytes       int64  `json:"fullBytes"`
}

var (
	ErrVersion = errors.New("invalid update versions")
	ErrBusy    = errors.New("update in progress")
	updateLock sync.Mutex
)

func version(s string) ([3]uint64, bool) {
	var parts [3]uint64
	fields := strings.Split(s, ".")
	if len(fields) != len(parts) {
		return parts, false
	}
	for i, field := range fields {
		n, err := strconv.ParseUint(field, 10, 53)
		if err != nil || strconv.FormatUint(n, 10) != field {
			return parts, false
		}
		parts[i] = n
	}
	return parts, true
}

func suffix(goos, arch string) string {
	switch goos + "/" + arch {
	case "darwin/arm64":
		return "macOS-arm64.dmg"
	case "windows/amd64":
		return "Windows-x64.exe"
	}
	return ""
}

// Prepare accepts only canonical numeric versions. Neither the filesystem root
// nor any part of the repository or network configuration comes from the API.
func Prepare(ctx context.Context, from, to string) (Result, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Result{}, err
	}
	return prepare(ctx, home, suffix(runtime.GOOS, runtime.GOARCH), from, to, github{http.DefaultTransport})
}

func prepare(ctx context.Context, home, platform, from, to string, gh github) (Result, error) {
	v1, ok1 := version(from)
	v2, ok2 := version(to)
	if !ok1 || !ok2 || slices.Compare(v1[:], v2[:]) >= 0 {
		return Result{}, ErrVersion
	}
	if platform == "" || !filepath.IsAbs(home) {
		return Result{}, errRelease
	}
	if !updateLock.TryLock() {
		return Result{}, ErrBusy
	}
	defer updateLock.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()

	oldName := "Lumi-" + from + "-" + platform
	newName := "Lumi-" + to + "-" + platform
	root, err := downloads(home)
	if err != nil {
		return Result{}, err
	}
	defer root.Close()
	if _, err := root.Lstat(newName); !errors.Is(err, os.ErrNotExist) {
		return Result{}, errRelease
	}
	info, err := root.Lstat(oldName)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxAsset {
		return Result{}, errRelease
	}
	old, err := root.OpenFile(oldName, os.O_RDONLY|readFlags, 0)
	if err != nil {
		return Result{}, err
	}
	defer old.Close()
	opened, err := old.Stat()
	if err != nil || !os.SameFile(info, opened) || !exactFile(old, opened, oldName) {
		return Result{}, errRelease
	}

	previous, err := gh.metadata(ctx, from)
	if err != nil {
		return Result{}, err
	}
	base, err := previous.find(oldName)
	if err != nil || base.Size != opened.Size() || base.verify(ctx, old, io.Discard) != nil {
		return Result{}, errRelease
	}
	next, err := gh.metadata(ctx, to)
	if err != nil {
		return Result{}, err
	}
	full, err := next.find(newName)
	if err != nil {
		return Result{}, err
	}
	patch, err := next.find(newName + ".from-" + from + ".bsdiff")
	if err != nil || patch.Size*10 >= full.Size*9 {
		return Result{}, errRelease
	}

	delta, cleanup, err := temporary(root)
	if err != nil {
		return Result{}, err
	}
	defer cleanup()
	if err := gh.download(ctx, to, patch, delta); err != nil {
		return Result{}, err
	}
	out, cleanup, err := temporary(root)
	if err != nil {
		return Result{}, err
	}
	defer cleanup()
	if err := apply(ctx, out, old, delta, base.Size, patch.Size, full.Size); err != nil {
		return Result{}, err
	}
	if err := out.Sync(); err != nil {
		return Result{}, err
	}
	if err := full.verify(ctx, io.NewSectionReader(out, 0, full.Size+1), io.Discard); err != nil {
		return Result{}, err
	}
	// A hard link publishes the complete file atomically and, unlike Rename,
	// fails if another writer created the destination during the download.
	name := filepath.Base(out.Name())
	st, err := out.Stat()
	if err != nil || st.Size() != full.Size {
		return Result{}, errRelease
	}
	entry, err := root.Lstat(name)
	if err != nil || !os.SameFile(st, entry) || ctx.Err() != nil {
		return Result{}, errRelease
	}
	if err := root.Link(name, newName); err != nil {
		return Result{}, err
	}
	return Result{Installer: newName, DownloadedBytes: patch.Size, FullBytes: full.Size}, nil
}

func downloads(home string) (*os.Root, error) {
	info, err := os.Lstat(home)
	if err != nil || !info.IsDir() {
		return nil, errRelease
	}
	parent, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	opened, err := parent.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		return nil, errRelease
	}
	info, err = parent.Lstat("Downloads")
	if err != nil || !info.IsDir() {
		return nil, errRelease
	}
	root, err := parent.OpenRoot("Downloads")
	if err != nil {
		return nil, err
	}
	opened, err = root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		root.Close()
		return nil, errRelease
	}
	return root, nil
}

func temporary(root *os.Root) (*os.File, func(), error) {
	name := ".lumi-" + rand.Text() + ".tmp"
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, nil, err
	}
	return f, func() {
		// Leave a replacement entry alone if the temporary name was moved.
		held, statErr := f.Stat()
		f.Close()
		if entry, err := root.Lstat(name); err == nil && statErr == nil && os.SameFile(held, entry) {
			root.Remove(name)
		}
	}, nil
}
