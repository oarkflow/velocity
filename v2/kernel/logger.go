package kernel

import (
	"log/slog"
	"os"

	"github.com/oarkflow/velocity/v2/api"
)

// slogLogger adapts *slog.Logger to api.Logger. The kernel logs
// through slog (structured, level-filtered, handler-swappable via
// WithLogger/WithLogLevel) instead of the previous hardcoded stdlib
// logger that printed Debug unconditionally.
type slogLogger struct{ l *slog.Logger }

func newSlogLogger(level slog.Level) *slogLogger {
	return &slogLogger{l: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))}
}

func (s *slogLogger) withPlugin(name string) *slogLogger {
	return &slogLogger{l: s.l.With("plugin", name)}
}

func sanitizeKV(kv []any) []any {
	if len(kv)%2 == 0 {
		return kv
	}
	out := make([]any, 0, len(kv)+1)
	out = append(out, kv...)
	return append(out, "<missing value>")
}

func (s *slogLogger) Debug(msg string, kv ...any) { s.l.Debug(msg, sanitizeKV(kv)...) }
func (s *slogLogger) Info(msg string, kv ...any)  { s.l.Info(msg, sanitizeKV(kv)...) }
func (s *slogLogger) Warn(msg string, kv ...any)  { s.l.Warn(msg, sanitizeKV(kv)...) }
func (s *slogLogger) Error(msg string, kv ...any) { s.l.Error(msg, sanitizeKV(kv)...) }

var _ api.Logger = (*slogLogger)(nil)
