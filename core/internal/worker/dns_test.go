package worker

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"
)

type workerListener struct {
	net.Listener
	accept func() error
}

func (l workerListener) Accept() (net.Conn, error) { return nil, l.accept() }
func (l workerListener) Close() error              { return nil }

func TestDetachedWorkerLease(t *testing.T) {
	// One healthy interval, two with a live parent, two orphaned. Use
	// synthetic ticks so neither scheduling nor wall-clock time determines it.
	ticks := make(chan time.Time, 5)
	for range cap(ticks) {
		ticks <- time.Time{}
	}
	health := make(chan struct{}, 1)
	health <- struct{}{}
	parents := []int{42, 42, 1, 1}
	parent := func() int {
		pid := parents[0]
		parents = parents[1:]
		return pid
	}
	// Returning a closed tick source after the supplied events would hide
	// missed checks, so use an explicit deadline as a failure bound instead.
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- waitWorker(nil, nil, nil, ticks, health, parent) }()
	select {
	case err := <-result:
		if err == nil || len(ticks) != 0 || len(parents) != 0 {
			t.Fatalf("unexpected exit: %v, ticks=%d, parents=%v", err, len(ticks), parents)
		}
	case <-ctx.Done():
		t.Fatal("detached worker did not quit")
	}
}

func TestWorkerDNSCleanup(t *testing.T) {
	for _, mode := range []string{"shutdown", "signal", "ipc failure", "dns failure"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			signals := make(chan os.Signal, 1)
			failed := make(chan error, 1)
			failure := errors.New("failure")
			mux := http.NewServeMux()
			var events []string
			dns := dnsSession{stop: func() { events = append(events, "dns") }, failed: failed}
			ln := workerListener{accept: func() error {
				switch mode {
				case "ipc failure":
					return failure
				case "dns failure":
					failed <- failure
				case "shutdown":
					mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/internal/shutdown", nil))
				case "signal":
					signals <- syscall.SIGTERM
				}
				<-ctx.Done()
				return net.ErrClosed
			}}
			err := serveWorker(ln, mux, signals, dns, func() {
				events = append(events, "cancel")
				cancel()
			})
			if !slices.Equal(events, []string{"dns", "cancel"}) {
				t.Fatal(events)
			}
			if mode == "ipc failure" || mode == "dns failure" {
				if !errors.Is(err, failure) {
					t.Fatal(err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}
