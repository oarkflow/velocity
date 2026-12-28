package api

import (
	"context"
	"errors"
	"time"
)

var (
	ErrSchedulerInvalid = errors.New("scheduler: invalid schedule")
	ErrSchedulerFenced  = errors.New("scheduler: stale fencing token")
)

// SchedulerJob is one persistent scheduled operation dispatch.
type SchedulerJob struct {
	ID        string
	Name      string
	Kind      string // cron|once|interval
	Cron      string
	At        time.Time
	Interval  time.Duration
	Operation string
	Input     map[string]any
	Tenant    string
	NextRun   time.Time
	LastRun   time.Time
	LastError string
	RunCount  int
	Enabled   bool
}

// SchedulerLease is a fencing lease: only the highest token may fire.
type SchedulerLease struct {
	Holder    string
	Token     uint64
	ExpiresAt time.Time
}

// SchedulerService is provided by plugins/scheduler as "scheduler".
type SchedulerService interface {
	ScheduleCron(job SchedulerJob) (*SchedulerJob, error)
	ScheduleOnce(job SchedulerJob) (*SchedulerJob, error)
	ScheduleInterval(job SchedulerJob) (*SchedulerJob, error)
	Cancel(id string) error
	List() []*SchedulerJob
	AcquireLease(holder string, ttl time.Duration) (SchedulerLease, error)
	// Tick fires all due jobs if lease is current; returns fired count.
	// Exposed for deterministic tests and leader loops.
	Tick(ctx context.Context, now time.Time, lease SchedulerLease) (int, error)
}
