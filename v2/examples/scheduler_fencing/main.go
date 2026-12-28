// Command scheduler_fencing demonstrates durable schedules and leader
// fencing. A stale leader token cannot fire work after a newer lease wins.
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/oarkflow/velocity/v2/api"
	"github.com/oarkflow/velocity/v2/plugins/operation"
	"github.com/oarkflow/velocity/v2/plugins/scheduler"
)

func main() {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	kv := operation.NewMemKV()
	fired := 0
	svc := scheduler.NewService(
		scheduler.WithKV(kv),
		scheduler.WithClock(func() time.Time { return now }),
		scheduler.WithFireFunc(func(_ context.Context, job api.SchedulerJob) error {
			fired++
			fmt.Printf("fired %q operation=%s input=%v\n", job.Name, job.Operation, job.Input)
			return nil
		}),
	)

	_, err := svc.ScheduleOnce(api.SchedulerJob{
		ID: "welcome", Name: "Welcome email", At: now,
		Operation: "mail.send", Input: map[string]any{"to": "ada@example.test"},
	})
	must(err)
	cron, err := svc.ScheduleCron(api.SchedulerJob{
		ID: "hourly", Name: "Hourly report", Cron: "0 * * * *", Operation: "report.build",
	})
	must(err)
	fmt.Printf("persisted schedules: %d; next hourly run: %s\n", len(svc.List()), cron.NextRun.Format(time.RFC3339))

	leaderA, err := svc.AcquireLease("node-a", time.Minute)
	must(err)
	if _, err := svc.AcquireLease("node-b", time.Minute); err != nil {
		fmt.Printf("second live leader refused: %v\n", err)
	}
	n, err := svc.Tick(ctx, now, leaderA)
	must(err)
	fmt.Printf("node-a fired %d due job(s)\n", n)

	// After the lease expires, node-b takes over with a higher token.
	now = now.Add(2 * time.Minute)
	leaderB, err := svc.AcquireLease("node-b", time.Minute)
	must(err)
	if _, err := svc.Tick(ctx, now, leaderA); err != nil {
		fmt.Printf("stale node-a token refused: %v\n", err)
	}
	_, err = svc.Tick(ctx, now, leaderB)
	must(err)

	// A new service instance reloads the job records from the same KV.
	restarted := scheduler.NewService(scheduler.WithKV(kv), scheduler.WithClock(func() time.Time { return now }))
	must(restarted.Load(ctx))
	fmt.Printf("jobs after service restart: %d; callback firings: %d\n", len(restarted.List()), fired)
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
