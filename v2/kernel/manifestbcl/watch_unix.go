//go:build !windows

package manifestbcl

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/oarkflow/velocity/v2/kernel"
)

// WatchWithSignal is Watch plus an immediate reload on SIGHUP
// (Unix only; Windows falls back to polling).
func WatchWithSignal(ctx context.Context, path string, interval time.Duration, onChange func(kernel.Manifest) error, onError func(error)) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	if onChange == nil {
		return
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP)
	defer signal.Stop(sig)

	w := &watcher{path: path, last: fileStamp(path), onChange: onChange, onError: onError}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.check()
		case <-sig:
			m, err := Load(path)
			if err != nil {
				if onError != nil {
					onError(err)
				}
				continue
			}
			if err := onChange(m); err != nil {
				if onError != nil {
					onError(err)
				}
				continue
			}
			w.last = fileStamp(path)
			w.failed = stamp{}
		}
	}
}
