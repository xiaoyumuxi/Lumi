//go:build !darwin && !windows

package autostart

// Set is a no-op on non-desktop platforms.
func Set(enabled bool, selfExe string) error { return nil }

// IsEnabled returns false on non-desktop platforms.
func IsEnabled() bool { return false }
