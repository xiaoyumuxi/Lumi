//go:build !darwin && !windows

package sysproxy

func Enable(host string, port int) error                         { return nil }
func EnableWithBypass(host string, port int, bypass []string) error { return nil }
func EnablePAC(pacURL string) error                              { return nil }
func Matches(host string, port int, mode, pacURL string) bool    { return true }
func Clear() error                                               { return nil }
