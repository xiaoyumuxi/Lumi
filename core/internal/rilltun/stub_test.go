//go:build !darwin || ios || !with_gvisor

package rilltun

import "testing"

func TestUnavailable(t *testing.T) {
	if s, err := Start(-1, 1500, 7890, ""); err == nil || s != nil {
		t.Fatal("unsupported stack must fail closed")
	}
}
