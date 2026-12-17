//go:build !darwin || ios

package sysproxy

import (
	"errors"
	"testing"
)

func TestRillUnsupported(t *testing.T) {
	dir := t.TempDir()
	if err := AcquireRill(dir, 7890, ""); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("AcquireRill: %v", err)
	}
	if err := ReleaseRill(dir); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("ReleaseRill: %v", err)
	}
}
