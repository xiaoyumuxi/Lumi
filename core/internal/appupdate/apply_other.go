//go:build !darwin && !windows

package appupdate

func platformHandoff(appDir, stageDir string) error {
	return ErrUnsupported
}

func RunApplyHelper(args []string) error {
	return ErrUnsupported
}
