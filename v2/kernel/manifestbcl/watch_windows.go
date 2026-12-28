//go:build windows

package manifestbcl

import (
	"context"
	"time"

	"github.com/oarkflow/velocity/v2/kernel"
)

// WatchWithSignal on Windows is identical to Watch (no SIGHUP).
func WatchWithSignal(ctx context.Context, path string, interval time.Duration, onChange func(kernel.Manifest) error, onError func(error)) {
	Watch(ctx, path, interval, onChange, onError)
}
