// Command lumi-tsnet runs an embedded, userspace Tailscale node (tsnet) with
// a loopback SOCKS5 proxy and a token-protected loopback control API.
//
// It never installs a system TUN interface: all tailnet traffic stays inside
// this process and is reached via the local SOCKS5 proxy, so 100.64.0.0/10,
// *.ts.net and subnet routes can coexist with other VPN clients.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Lumi/lumi-tsnet/internal/server"
	"github.com/Lumi/lumi-tsnet/internal/socks"
)

// tokenEnvVar holds the shared bearer token. It is intentionally never
// accepted as a command-line flag (argv is visible to other local processes).
const tokenEnvVar = "LUMI_TSNET_TOKEN"

type readyMessage struct {
	Ready       bool   `json:"ready"`
	ControlAddr string `json:"controlAddr"`
	SocksAddr   string `json:"socksAddr"`
}

type options struct {
	stateDir     string
	controlAddr  string
	socksAddr    string
	hostname     string
	controlURL   string
	acceptRoutes bool
	exitNode     string
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "lumi-tsnet: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("lumi-tsnet", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: lumi-tsnet --state-dir DIR --control ADDR [options]\n\n")
		fmt.Fprintf(fs.Output(), "Embedded userspace Tailscale node with a loopback SOCKS5 proxy.\n")
		fmt.Fprintf(fs.Output(), "The shared control-API token is read from $%s (never from flags).\n\n", tokenEnvVar)
		fs.PrintDefaults()
	}

	var opts options
	fs.StringVar(&opts.stateDir, "state-dir", "", "persistent node state directory (required, created 0700)")
	fs.StringVar(&opts.controlAddr, "control", "", "loopback address for the control HTTP API, e.g. 127.0.0.1:7777 (required)")
	fs.StringVar(&opts.socksAddr, "socks", "127.0.0.1:0", "loopback address for the local SOCKS5 proxy (0 picks a free port)")
	fs.StringVar(&opts.hostname, "hostname", "lumi", "Tailscale node hostname")
	fs.StringVar(&opts.controlURL, "control-url", "", "custom coordination server URL (https://, or http:// on loopback)")
	fs.BoolVar(&opts.acceptRoutes, "accept-routes", true, "accept subnet routes advertised by tailnet peers")
	fs.StringVar(&opts.exitNode, "exit-node", "", "optional exit node IP or node ID")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	if opts.stateDir == "" {
		return errors.New("--state-dir is required")
	}
	if opts.controlAddr == "" {
		return errors.New("--control is required")
	}
	if err := socks.ValidateLoopbackAddr(opts.controlAddr); err != nil {
		return fmt.Errorf("--control: %w", err)
	}
	if err := socks.ValidateLoopbackAddr(opts.socksAddr); err != nil {
		return fmt.Errorf("--socks: %w", err)
	}

	cfg := server.Config{
		StateDir:     opts.stateDir,
		ControlAddr:  opts.controlAddr,
		Hostname:     opts.hostname,
		ControlURL:   opts.controlURL,
		AcceptRoutes: opts.acceptRoutes,
		ExitNode:     opts.exitNode,
		Token:        os.Getenv(tokenEnvVar),
	}
	mgr, err := server.New(cfg)
	if err != nil {
		return err
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	// Android app UIDs cannot enumerate interfaces via netlink, and tsnet's
	// netmon takes its initial interface state synchronously in StartTS. Seed
	// it from the ConnectivityManager snapshot passed by the host so the very
	// first link state includes a default route.
	if raw := os.Getenv("LUMI_TSNET_NETWORKS"); raw != "" {
		if err := server.SeedNetworks(raw); err != nil {
			return fmt.Errorf("seed networks: %w", err)
		}
	}

	if err := mgr.StartTS(ctx); err != nil {
		_ = mgr.Close()
		return err
	}

	// The SOCKS5 proxy forwards everything through tsnet's userspace
	// dialer, so Tailscale IPs, subnet routes and MagicDNS names work
	// without any system routing changes.
	socksSrv, err := socks.Listen(socks.Config{
		ListenAddr: opts.socksAddr,
		Dial:       mgr.DialContext,
	})
	if err != nil {
		_ = mgr.Close()
		return err
	}
	boundSocks := socksSrv.Addr().String()
	if err := mgr.SetSocksAddr(boundSocks); err != nil {
		_ = socksSrv.Close()
		_ = mgr.Close()
		return err
	}
	if err := mgr.StartHTTP(); err != nil {
		_ = socksSrv.Close()
		_ = mgr.Close()
		return err
	}

	ready := readyMessage{
		Ready:       true,
		ControlAddr: mgr.ControlAddr(),
		SocksAddr:   boundSocks,
	}
	line, err := json.Marshal(ready)
	if err != nil {
		_ = socksSrv.Close()
		_ = mgr.Close()
		return err
	}
	if _, err := fmt.Fprintln(os.Stdout, string(line)); err != nil {
		_ = socksSrv.Close()
		_ = mgr.Close()
		return fmt.Errorf("write ready line: %w", err)
	}

	// Wait for SIGINT/SIGTERM or POST /stop.
	select {
	case <-ctx.Done():
	case <-mgr.StopChan():
	}

	// Stop accepting proxy connections first, then the control API and the
	// tsnet backend. Both calls are idempotent.
	_ = socksSrv.Close()
	if err := mgr.Close(); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}
