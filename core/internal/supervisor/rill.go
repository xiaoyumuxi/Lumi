package supervisor

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"

	"nexa-core/internal/model"
)

func rillRequested() bool {
	_, node := os.LookupEnv("LUMI_RILL_NODE")
	_, bin := os.LookupEnv("LUMI_RILL_BIN")
	_, modules := os.LookupEnv("LUMI_RILL_MODULE_DIR")
	return node || bin || modules
}

func validateRillSettings(settings model.Settings) error {
	switch {
	case settings.SystemProxy:
		return errors.New("Rill: SystemProxy must be disabled")
	case settings.Mode != "global":
		return errors.New("Rill requires global mode")
	case settings.TunMode || settings.AllowLan:
		return errors.New("Rill does not support TUN or AllowLan")
	case settings.Dns.Override || settings.FakeIP || len(settings.Dns.Hosts) != 0:
		return errors.New("Rill does not support DNS overrides or FakeIP")
	case settings.MixedPort < 1 || settings.MixedPort > 65535 || settings.ApiPort < 1 || settings.ApiPort > 65535 || settings.MixedPort == settings.ApiPort:
		return errors.New("Rill requires distinct valid mixed and API ports")
	}
	return nil
}

func (s *Supervisor) rillCommand(profile model.Profile, settings model.Settings, ts model.TailscaleConfig) (*exec.Cmd, error) {
	if s.mobile != nil || runtime.GOOS == "android" || runtime.GOOS == "ios" || rillPrivileged() {
		return nil, errors.New("Rill requires an unprivileged desktop supervisor")
	}
	if err := validateRillSettings(settings); err != nil {
		return nil, err
	}
	if ts.Enabled && profile.InjectTailscale {
		return nil, errors.New("Rill does not support Tailscale injection")
	}
	ipc, err := netip.ParseAddrPort(s.ipcAddr)
	if err != nil || ipc.Addr().String() != "127.0.0.1" || ipc.Port() == 0 || ipc.String() != s.ipcAddr || int(ipc.Port()) == settings.MixedPort || int(ipc.Port()) == settings.ApiPort {
		return nil, errors.New("Rill requires a distinct 127.0.0.1 IPC port")
	}
	bin, name := os.Getenv("LUMI_RILL_BIN"), os.Getenv("LUMI_RILL_NODE")
	if !filepath.IsAbs(bin) || !rillText(bin) || !validRillName(name) {
		return nil, errors.New("Rill requires absolute LUMI_RILL_BIN and exact LUMI_RILL_NODE")
	}
	info, err := os.Stat(bin)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return nil, errors.New("invalid LUMI_RILL_BIN")
	}
	n, err := parseRillNode(profile, name)
	if err != nil {
		return nil, err
	}
	local := func(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }
	args := []string{"--listen", local(settings.MixedPort), "--inbound", "mixed", "--lumi-ipc", s.ipcAddr, "--lumi-api", local(settings.ApiPort)}
	if dir, ok := os.LookupEnv("LUMI_RILL_MODULE_DIR"); ok {
		if !filepath.IsAbs(dir) || !rillText(dir) {
			return nil, errors.New("Rill requires an absolute LUMI_RILL_MODULE_DIR")
		}
		// The native Rill loader verifies module signatures, with no static fallback.
		args = append(args, "native-"+n.protocol, "--module-dir", dir)
	} else {
		args = append(args, n.protocol)
	}
	args = append(args, "--server", net.JoinHostPort(n.server, n.port))
	if n.plain {
		args = append(args, "--plain")
	} else {
		args = append(args, "--sni", n.sni)
	}
	env := []string{"RILL_LUMI_NODE=" + name}
	if n.protocol == "vless" {
		env = append(env, "RILL_VLESS_UUID="+n.auth)
	} else {
		env = append(env, "RILL_HY2_AUTH="+n.auth)
	}
	if n.wsHost != "" {
		args = append(args, "--ws-host", n.wsHost, "--ws-path-env")
		env = append(env, "RILL_WS_PATH="+n.wsPath)
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	// Leave stdout/stderr nil: external binaries may echo credentials.
	return cmd, nil
}
