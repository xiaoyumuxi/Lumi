//go:build !darwin || ios

package sysproxy

import (
	"errors"
	"fmt"
)

var errRillUnsupported = fmt.Errorf("Rill system proxy requires macOS: %w", errors.ErrUnsupported)

func AcquireRill(dataDir string, port int, bypass string) error { return errRillUnsupported }
func ReleaseRill(dataDir string) error                          { return errRillUnsupported }
