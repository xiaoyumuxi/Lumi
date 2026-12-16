//go:build !darwin

package appupdate

func resolveTranslocatedApp(string) (string, error) { return "", ErrPermission }
