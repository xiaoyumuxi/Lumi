package worker

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"nexa-core/internal/model"
	"nexa-core/internal/storage"
)

// TransportCapabilities reports the patches compiled into this executable.
// Embedded runtimes share their host's environment and must never opt in.
func TransportCapabilities(embedded bool) (policy, customDERP bool) {
	if embedded || runtime.GOOS == "android" || runtime.GOOS == "ios" {
		return false, false
	}
	return transportPatched, customDERPPatched
}

func CheckTransport(cfg model.TailscaleConfig, embedded bool) error {
	if err := cfg.ValidateTransport(); err != nil {
		return err
	}
	policy, customDERP := TransportCapabilities(embedded)
	if cfg.PinnedExitID != "" && !policy {
		return errors.New("exit relay is not supported by this worker")
	}
	if cfg.TransportPolicy != "auto" && !policy {
		return errors.New("transportPolicy is not supported by this worker")
	}
	if cfg.CustomDERPURL != "" && !customDERP {
		return errors.New("customDerpUrl is not supported by this worker")
	}
	return nil
}

const (
	exitEnv   = "LUMI_TS_EXIT_ID"
	relayEnv  = "LUMI_TS_RELAY_ID"
	policyEnv = "LUMI_TS_POLICY"
	derpEnv   = "LUMI_TS_DERP_URL"
)

func clearTransportEnv() error {
	return errors.Join(os.Unsetenv(policyEnv), os.Unsetenv(derpEnv), os.Unsetenv(exitEnv), os.Unsetenv(relayEnv))
}

// Only Run owns the process environment. Read the same preferences for both
// ordinary and elevated workers; never pass them on the command line.
func configureTransport(configPath string) error {
	if err := clearTransportEnv(); err != nil {
		return errors.New("cannot clear inherited Tailscale transport settings")
	}
	cfg, err := storage.ReadTailscale(filepath.Dir(configPath))
	if err != nil {
		return errors.New("cannot read Tailscale preferences")
	}
	if err := CheckTransport(cfg, false); err != nil {
		return err
	}
	if cfg.PinnedExitID != "" {
		if os.Setenv(exitEnv, cfg.PinnedExitID) != nil || os.Setenv(relayEnv, cfg.ExitRelayID) != nil {
			return errors.New("cannot set Tailscale exit relay binding")
		}
	}
	if cfg.TransportPolicy != "auto" {
		if err := os.Setenv(policyEnv, cfg.TransportPolicy); err != nil {
			return errors.New("cannot set Tailscale transport policy")
		}
	}
	if cfg.CustomDERPURL != "" {
		if err := os.Setenv(derpEnv, cfg.CustomDERPURL); err != nil {
			return errors.New("cannot set Tailscale home DERP")
		}
	}
	return nil
}
