package appupdate

import (
	"os"
	"path/filepath"
	"syscall"
)

func mountString(field []int8) string {
	var b []byte
	for _, c := range field {
		if c == 0 {
			return string(b)
		}
		b = append(b, byte(c))
	}
	return ""
}

// Gatekeeper can present an installed bundle through a read-only nullfs mount.
// Never guess the destination from a matching bundle name in /Applications.
func resolveTranslocatedApp(app string) (string, error) {
	var fs syscall.Statfs_t
	if syscall.Statfs(app, &fs) != nil || mountString(fs.Fstypename[:]) != "nullfs" {
		return "", ErrPermission
	}
	mount := mountString(fs.Mntonname[:])
	source := mountString(fs.Mntfromname[:])
	home, _ := os.UserHomeDir()
	if !validMountSource(app, mount, source, home) {
		return "", ErrPermission
	}
	if real, err := filepath.EvalSymlinks(source); err != nil || real != source {
		return "", ErrPermission
	}
	// nullfs aliases have different device IDs but preserve the inode.
	for _, rel := range []string{".", "Contents/MacOS/nexa-core"} {
		var a, b syscall.Stat_t
		if syscall.Lstat(filepath.Join(app, rel), &a) != nil || syscall.Lstat(filepath.Join(source, rel), &b) != nil ||
			a.Ino != b.Ino || a.Mode != b.Mode || b.Mode&syscall.S_IFMT == syscall.S_IFLNK {
			return "", ErrPermission
		}
	}
	return source, nil
}

func validMountSource(app, mount, source, home string) bool {
	if !filepath.IsAbs(mount) || filepath.Base(filepath.Dir(mount)) != "AppTranslocation" ||
		app != filepath.Join(mount, "d", "Lumi.app") {
		return false
	}
	return source == "/Applications/Lumi.app" ||
		(filepath.IsAbs(home) && source == filepath.Join(home, "Applications", "Lumi.app"))
}
