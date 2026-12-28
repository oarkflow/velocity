package scheduler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

func TestCronParser(t *testing.T) {
	base := time.Date(2026, 12, 28, 10, 7, 30, 0, time.UTC) // Monday
	cases := []struct{ expr, want string }{
		{"*/15 * * * *", "2026-12-28T10:15:00Z"},
		{"0 9 * * 1-5", "2026-12-29T09:00:00Z"},
		{"30 8 1 * *", "2027-01-01T08:30:00Z"},
		{"0 0 29 2 *", "2028-02-29T00:00:00Z"},
		{"5,10 * * * *", "2026-12-28T10:10:00Z"},
	}
	for _, c := range cases {
		expr, err := ParseCron(c.expr)
		if err != nil {
			t.Fatalf("%s: %v", c.expr, err)
		}
		next, err := expr.Next(base)
		if err != nil || next.Format(time.RFC3339) != c.want {
			t.Fatalf("%s next=%s err=%v want %s", c.expr, next.Format(time.RFC3339), err, c.want)
		}
	}
	for _, bad := range []string{"* * * *", "61 * * * *", "0 9 * * MON", "*/0 * * * *", "5-2 * * * *"} {
		if _, err := ParseCron(bad); err == nil {
			t.Fatalf("bad cron %q accepted", bad)
		}
	}
}

func TestSchedulerFencingAndFiring(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	var fired []string
	s := NewService(WithClock(func() time.Time { return now }),
		WithFireFunc(func(_ context.Context, j api.SchedulerJob) error {
			fired = append(fired, j.Name)
			return nil
		}))
	if _, err := s.ScheduleOnce(api.SchedulerJob{Name: "once", At: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ScheduleInterval(api.SchedulerJob{Name: "beat", Interval: time.Minute}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ScheduleCron(api.SchedulerJob{Name: "bad", Cron: "nope"}); !errors.Is(err, api.ErrSchedulerInvalid) {
		t.Fatalf("bad cron job: %v", err)
	}
	leaseA, err := s.AcquireLease("leader-a", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcquireLease("leader-b", time.Minute); !errors.Is(err, api.ErrSchedulerFenced) {
		t.Fatalf("second leader acquired live lease: %v", err)
	}
	now = now.Add(2 * time.Minute)
	// Lease expired: b takes over with a higher fencing token; a is fenced.
	leaseB, err := s.AcquireLease("leader-b", time.Minute)
	if err != nil || leaseB.Token <= leaseA.Token {
		t.Fatalf("takeover: %+v %v", leaseB, err)
	}
	if _, err := s.Tick(ctx, now, leaseA); !errors.Is(err, api.ErrSchedulerFenced) {
		t.Fatalf("stale leader ticked: %v", err)
	}
	n, err := s.Tick(ctx, now, leaseB)
	if err != nil || n != 2 || len(fired) != 2 {
		t.Fatalf("tick fired=%d %v %v", n, fired, err)
	}
	// Once job disabled; interval rescheduled.
	now = now.Add(2 * time.Minute)
	leaseB, _ = s.AcquireLease("leader-b", time.Minute)
	n, _ = s.Tick(ctx, now, leaseB)
	if n != 1 {
		t.Fatalf("second tick fired=%d want 1 (interval only)", n)
	}
}
