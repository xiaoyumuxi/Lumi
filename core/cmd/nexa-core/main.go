package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	C "github.com/sagernet/sing-box/constant"

	"nexa-core/internal/appupdate"
	"nexa-core/internal/storage"
	"nexa-core/internal/supervisor"
	"nexa-core/internal/tunhelper"
	"nexa-core/internal/worker"
)

func rejectSetuid(uid, euid int, mode os.FileMode) bool {
	return uid != euid || mode&os.ModeSetuid != 0
}

func main() {
	exe, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	info, err := os.Stat(exe)
	if err != nil {
		log.Fatal(err)
	}
	if rejectSetuid(os.Getuid(), os.Geteuid(), info.Mode()) {
		log.Fatal("refusing to run nexa-core as setuid")
	}
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: nexa-core <daemon|worker|helper|version> [flags]")
		os.Exit(2)
	}

	switch os.Args[1] {
	case "version":
		fmt.Printf("nexa-core (sing-box %s)\n", C.Version)
	case "worker":
		if err := worker.Run(os.Args[2:]); err != nil {
			log.Fatalf("worker error: %v", err)
		}
	case "helper":
		if err := tunhelper.Run(os.Args[2:]); err != nil {
			log.Fatalf("helper error: %v", err)
		}
	case "apply-update":
		if err := appupdate.RunApplyHelper(os.Args[2:]); err != nil {
			log.Fatalf("apply-update error: %v", err)
		}
	case "daemon":
		if err := runDaemon(os.Args[2:]); err != nil {
			log.Fatalf("daemon error: %v", err)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		os.Exit(2)
	}
}

func runDaemon(args []string) error {
	home, _ := os.UserHomeDir()
	defaultDataDir := filepath.Join(home, ".nexa")

	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	listenAddr := fs.String("listen", "127.0.0.1:9091", "control API listen address")
	ipcAddr := fs.String("ipc", "127.0.0.1:9092", "worker loopback IPC address")
	dataDir := fs.String("data-dir", defaultDataDir, "persistent data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	store, err := storage.New(*dataDir)
	if err != nil {
		return err
	}

	sup, err := supervisor.New(store, *ipcAddr)
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:    *listenAddr,
		Handler: sup.Handler(),
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("nexa-core daemon listening on http://%s (sing-box %s, data=%s)", *listenAddr, C.Version, *dataDir)
		if err := srv.Serve(listener); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	go func() {
		if err := sup.Bootstrap(); err != nil {
			log.Printf("initial worker boot warning: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errCh:
		sup.Shutdown()
		return err
	case <-sigCh:
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		sup.Shutdown()
		return nil
	case <-sup.UpdateExitCh():
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		sup.Shutdown()
		os.Exit(appupdate.RestartExitCode)
		return nil
	}
}
