package worker

import (
	"context"
	"fmt"
	"net/http"
	"os"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	sbjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

// Embedded owns one configuration generation, not the service's master FD.
type Embedded struct {
	instance *box.Box
	ctx      context.Context
	cancel   context.CancelFunc
}

func NewEmbedded(raw []byte, dataDir string, device *os.File) (*Embedded, error) {
	base := service.ContextWith(context.Background(), deprecated.NewStderrManager(log.StdLogger()))
	base = service.ExtendContext(include.Context(base))
	base = filemanager.WithDefault(base, dataDir, dataDir, os.Getuid(), os.Getgid())
	base = service.ContextWith[adapter.PlatformInterface](base, &vpnPlatform{device: device})
	opts, err := sbjson.UnmarshalExtendedContext[option.Options](base, raw)
	if err != nil {
		return nil, fmt.Errorf("parse sing-box config: %w", err)
	}
	ctx, cancel := context.WithCancel(base)
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("create sing-box: %w", err)
	}
	return &Embedded{instance: instance, ctx: ctx, cancel: cancel}, nil
}

func (e *Embedded) Start() (http.Handler, error) {
	if err := e.instance.Start(); err != nil {
		e.cancel() // Box.Start closes its scope on failure.
		return nil, fmt.Errorf("start sing-box: %w", err)
	}
	return controlHandler(e.ctx, e.instance), nil
}

func (e *Embedded) Close() error {
	e.cancel()
	return e.instance.Close()
}
