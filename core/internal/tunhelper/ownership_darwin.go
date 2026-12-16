//go:build darwin && !ios

package tunhelper

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"golang.org/x/sys/unix"
)

var tsProfileID = regexp.MustCompile(`^[0-9a-f]{4}$`)

// Only helper metadata determines the base. Never follow a state_directory
// supplied by the client, even when the config passed path validation.
func restoreTailscaleOwnership(meta helperMeta) error {
	if meta.UID <= 0 || meta.UID >= 1<<32-1 || !filepath.IsAbs(meta.Home) || meta.Home == "/" || filepath.Clean(meta.Home) != meta.Home {
		return errors.New("invalid TUN state owner or home")
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Open(meta.Home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW_ANY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for _, name := range []string{"", "Library", "Application Support", "Lumi"} {
		if name != "" {
			fd, err = unix.Openat(fd, name, flags, 0)
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			if err != nil {
				return err
			}
			defer unix.Close(fd)
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		if int(st.Uid) != meta.UID || st.Mode&0o022 != 0 {
			return errors.New("unsafe TUN state ancestor")
		}
	}
	return errors.Join(restoreStateEntry(fd, "tailscale-state", meta.UID, 0), restoreStateEntry(fd, "tailscale-sfm", meta.UID, 0))
}

// The layout is fixed: state root / profile-data / profile ID / netmap-cache.
// Unknown entries are never opened. Transfer directories after their contents.
func restoreStateEntry(parent int, name string, uid, depth int) error {
	dir := false
	switch depth {
	case 0:
		if name != "tailscale-state" && name != "tailscale-sfm" {
			return nil
		}
		dir = true
	case 1:
		switch name {
		case "profile-data":
			dir = true
		case "tailscaled.state", "tailscaled.log.conf", "tailscaled.log1.txt", "tailscaled.log2.txt":
		default:
			return nil
		}
	case 2:
		if !tsProfileID.MatchString(name) {
			return nil
		}
		dir = true
	case 3:
		if name != "netmap-cache" {
			return nil
		}
		dir = true
	case 4:
		key, err := hex.DecodeString(name)
		if err != nil || hex.EncodeToString(key) != name {
			return nil
		}
		switch string(key) {
		case "self", "msic", "dns", "derpmap", "ssh", "filter":
		default:
			return nil
		}
	default:
		return nil
	}
	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if dir {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat(parent, name, flags, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open %s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if (st.Uid != 0 && int(st.Uid) != uid) || st.Mode&0o7022 != 0 || (!dir && (st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Mode&0o111 != 0)) {
		return fmt.Errorf("unsafe TUN state entry %s", name)
	}
	var first error
	if dir {
		names, err := f.Readdirnames(-1)
		if err != nil {
			return err
		}
		for _, child := range names {
			if err := restoreStateEntry(fd, child, uid, depth+1); err != nil && first == nil {
				first = err
			}
		}
	}
	if st.Uid == 0 {
		return errors.Join(first, unix.Fchown(fd, uid, -1))
	}
	return first
}
