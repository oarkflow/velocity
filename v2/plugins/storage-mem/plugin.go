package mem

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// Plugin registers an in-memory Engine as the kernel's "storage" service.
// Has no dependencies and no background work.
type Plugin struct {
	engine   *Engine
	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// New constructs the plugin.
func New() *Plugin {
	return &Plugin{stopCh: make(chan struct{})}
}

func (p *Plugin) Name() string           { return "storage-mem" }
func (p *Plugin) Version() string        { return "0.1.0" }
func (p *Plugin) Dependencies() []string { return nil }

func (p *Plugin) Init(ctx context.Context, k api.Kernel) error {
	cfg := k.Config().Scoped(p.Name())
	maxKeys := cfg.Int("max_keys", 0)
	maxBytes := int64(cfg.Int("max_bytes", 0))
	if maxKeys < 0 || maxBytes < 0 {
		return fmt.Errorf("storage-mem: max_keys/max_bytes must not be negative")
	}
	p.engine = NewEngine(WithMaxKeys(maxKeys), WithMaxBytes(maxBytes))
	if err := k.Registry().Provide("storage", p.engine); err != nil {
		p.engine.Close()
		return err
	}
	return nil
}

func (p *Plugin) Start(ctx context.Context) error {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-p.stopCh:
				return
			case <-t.C:
				p.engine.ReapExpired()
			}
		}
	}()
	return nil
}

func (p *Plugin) Stop(ctx context.Context) error {
	p.stopOnce.Do(func() { close(p.stopCh) })
	p.wg.Wait()
	if p.engine == nil {
		return nil
	}
	return p.engine.Close()
}

func (p *Plugin) Health() api.Health {
	return api.Health{Status: "ok", Detail: "in-memory backend, no durability"}
}

var _ api.Plugin = (*Plugin)(nil)
