//go:build !darwin && !windows

package sysproxy

// Enable is a no-op outside macOS.
func Enable(host string, port int) error {
	return nil
}

// Clear is a no-op outside macOS.
func Clear() error {
	return nil
}
