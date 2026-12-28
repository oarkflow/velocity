// Package scheduler implements the scheduler plugin ("scheduler"):
// cron (own 5-field parser), one-shot, and interval jobs, persisted to
// KV (sched/) when wired, fired through the operation registry under a
// fencing lease so a stale leader cannot fire.
package scheduler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

type Service struct {
	mu       sync.Mutex
	jobs     map[string]*api.SchedulerJob
	kv       api.KVService
	reg      api.OperationRegistry
	fire     func(ctx context.Context, job api.SchedulerJob) error
	now      func() time.Time
	lease    api.SchedulerLease
	leaseSeq uint64
	holder   string
	leaseTTL time.Duration
}

type Option func(*Service)

func WithKV(kv api.KVService) Option                { return func(s *Service) { s.kv = kv } }
func WithRegistry(reg api.OperationRegistry) Option { return func(s *Service) { s.reg = reg } }
func WithFireFunc(f func(context.Context, api.SchedulerJob) error) Option {
	return func(s *Service) { s.fire = f }
}
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}
func WithHolder(holder string) Option       { return func(s *Service) { s.holder = holder } }
func WithLeaseTTL(ttl time.Duration) Option { return func(s *Service) { s.leaseTTL = ttl } }

func NewService(opts ...Option) *Service {
	s := &Service{jobs: map[string]*api.SchedulerJob{}, now: time.Now,
		holder: "scheduler-" + newID(), leaseTTL: 30 * time.Second}
	for _, o := range opts {
		o(s)
	}
	return s
}

func newID() string { var b [6]byte; _, _ = rand.Read(b[:]); return hex.EncodeToString(b[:]) }

func (s *Service) persist(ctx context.Context, j *api.SchedulerJob) {
	if s.kv == nil {
		return
	}
	if raw, err := json.Marshal(j); err == nil {
		_ = s.kv.Put(ctx, "sched/job/"+j.ID, raw)
	}
}

func (s *Service) Load(ctx context.Context) error {
	if s.kv == nil {
		return nil
	}
	items, _, err := s.kv.Scan(ctx, "sched/job/", 100000, "")
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, raw := range items {
		var j api.SchedulerJob
		if json.Unmarshal(raw, &j) == nil && j.ID != "" {
			jj := j
			s.jobs[j.ID] = &jj
		}
	}
	if raw, ok, err := s.kv.Get(ctx, "sched/lease"); err == nil && ok {
		_ = json.Unmarshal(raw, &s.lease)
		s.leaseSeq = s.lease.Token
	}
	return nil
}

func (s *Service) add(job api.SchedulerJob, next time.Time) (*api.SchedulerJob, error) {
	if job.Operation == "" && s.fire == nil {
		return nil, fmt.Errorf("%w: job needs an operation (or a fire func)", api.ErrSchedulerInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if job.ID == "" {
		job.ID = newID()
	}
	if _, dup := s.jobs[job.ID]; dup {
		return nil, fmt.Errorf("%w: job %q exists", api.ErrSchedulerInvalid, job.ID)
	}
	job.NextRun = next
	job.Enabled = true
	j := job
	s.jobs[j.ID] = &j
	s.persist(context.Background(), &j)
	cp := j
	return &cp, nil
}

func (s *Service) ScheduleCron(job api.SchedulerJob) (*api.SchedulerJob, error) {
	expr, err := ParseCron(job.Cron)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", api.ErrSchedulerInvalid, err)
	}
	next, err := expr.Next(s.now())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", api.ErrSchedulerInvalid, err)
	}
	job.Kind = "cron"
	return s.add(job, next)
}

func (s *Service) ScheduleOnce(job api.SchedulerJob) (*api.SchedulerJob, error) {
	if job.At.IsZero() {
		return nil, fmt.Errorf("%w: once job needs At", api.ErrSchedulerInvalid)
	}
	job.Kind = "once"
	return s.add(job, job.At)
}

func (s *Service) ScheduleInterval(job api.SchedulerJob) (*api.SchedulerJob, error) {
	if job.Interval <= 0 {
		return nil, fmt.Errorf("%w: interval job needs Interval > 0", api.ErrSchedulerInvalid)
	}
	job.Kind = "interval"
	return s.add(job, s.now().Add(job.Interval))
}

func (s *Service) Cancel(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.jobs[id]; !ok {
		return fmt.Errorf("%w: job %q not found", api.ErrSchedulerInvalid, id)
	}
	delete(s.jobs, id)
	if s.kv != nil {
		_ = s.kv.Delete(context.Background(), "sched/job/"+id)
	}
	return nil
}

func (s *Service) List() []*api.SchedulerJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*api.SchedulerJob, 0, len(s.jobs))
	for _, j := range s.jobs {
		cp := *j
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NextRun.Before(out[j].NextRun) })
	return out
}

// AcquireLease takes/renews the firing lease, issuing a strictly
// increasing fencing token. Fails while another holder's lease is live.
func (s *Service) AcquireLease(holder string, ttl time.Duration) (api.SchedulerLease, error) {
	if holder == "" {
		holder = s.holder
	}
	if ttl <= 0 {
		ttl = s.leaseTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.lease.Holder != "" && s.lease.Holder != holder && now.Before(s.lease.ExpiresAt) {
		return api.SchedulerLease{}, fmt.Errorf("%w: lease held by %q until %s",
			api.ErrSchedulerFenced, s.lease.Holder, s.lease.ExpiresAt.Format(time.RFC3339))
	}
	s.leaseSeq++
	s.lease = api.SchedulerLease{Holder: holder, Token: s.leaseSeq, ExpiresAt: now.Add(ttl)}
	if s.kv != nil {
		if raw, err := json.Marshal(s.lease); err == nil {
			_ = s.kv.Put(context.Background(), "sched/lease", raw)
		}
	}
	return s.lease, nil
}

func (s *Service) Tick(ctx context.Context, now time.Time, lease api.SchedulerLease) (int, error) {
	s.mu.Lock()
	if lease.Token == 0 || lease.Token != s.lease.Token || lease.Holder != s.lease.Holder {
		s.mu.Unlock()
		return 0, fmt.Errorf("%w: token %d is not current", api.ErrSchedulerFenced, lease.Token)
	}
	if now.After(s.lease.ExpiresAt) {
		s.mu.Unlock()
		return 0, fmt.Errorf("%w: lease expired", api.ErrSchedulerFenced)
	}
	var due []*api.SchedulerJob
	for _, j := range s.jobs {
		if j.Enabled && !j.NextRun.After(now) {
			due = append(due, j)
		}
	}
	sort.Slice(due, func(i, j int) bool { return due[i].NextRun.Before(due[j].NextRun) })
	s.mu.Unlock()

	fired := 0
	for _, j := range due {
		err := s.fireJob(ctx, *j)
		s.mu.Lock()
		j.LastRun = now
		j.RunCount++
		if err != nil {
			j.LastError = err.Error()
		} else {
			j.LastError = ""
		}
		switch j.Kind {
		case "once":
			j.Enabled = false
		case "interval":
			j.NextRun = now.Add(j.Interval)
		case "cron":
			if expr, perr := ParseCron(j.Cron); perr == nil {
				if next, nerr := expr.Next(now); nerr == nil {
					j.NextRun = next
				}
			}
		}
		s.persist(ctx, j)
		s.mu.Unlock()
		fired++
	}
	return fired, nil
}

func (s *Service) fireJob(ctx context.Context, job api.SchedulerJob) error {
	if s.fire != nil {
		return s.fire(ctx, job)
	}
	if s.reg == nil {
		return fmt.Errorf("%w: no operation registry wired", api.ErrSchedulerInvalid)
	}
	_, err := s.reg.Dispatch(ctx, api.OperationCall{Name: job.Operation,
		Input: job.Input, Tenant: job.Tenant, Source: "cron",
		IdempotencyKey: fmt.Sprintf("sched/%s/%d", job.ID, job.RunCount)})
	return err
}

// Run is the leader loop: acquire/renew lease, tick every interval.
func (s *Service) Run(ctx context.Context, tickInterval time.Duration) error {
	if tickInterval <= 0 {
		tickInterval = time.Second
	}
	t := time.NewTicker(tickInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case now := <-t.C:
			lease, err := s.AcquireLease(s.holder, s.leaseTTL)
			if err != nil {
				continue
			} // another leader holds it
			_, _ = s.Tick(ctx, now, lease)
		}
	}
}

var _ api.SchedulerService = (*Service)(nil)

// --- plugin wrapper ---

const pluginName = "scheduler"

type Plugin struct {
	svc    *Service
	kv     api.KVService
	reg    api.OperationRegistry
	cancel context.CancelFunc
}

type PluginOption func(*Plugin)

func WithPluginKV(kv api.KVService) PluginOption { return func(p *Plugin) { p.kv = kv } }
func WithPluginRegistry(r api.OperationRegistry) PluginOption {
	return func(p *Plugin) { p.reg = r }
}
func New(opts ...PluginOption) *Plugin {
	p := &Plugin{}
	for _, o := range opts {
		o(p)
	}
	return p
}
func (p *Plugin) Name() string                   { return pluginName }
func (p *Plugin) Version() string                { return "2.1.0" }
func (p *Plugin) Dependencies() []string         { return nil }
func (p *Plugin) OptionalDependencies() []string { return []string{"kv", "operation"} }
func (p *Plugin) ConfigSchema() map[string]any {
	return map[string]any{"tick_ms": "int", "lease_ttl_seconds": "int", "holder": "string"}
}
func (p *Plugin) Capabilities() []string { return []string{"scheduler.schedule"} }
func (p *Plugin) Service() *Service {
	if p.svc == nil {
		p.svc = NewService(WithKV(p.kv), WithRegistry(p.reg))
	}
	return p.svc
}
func (p *Plugin) Init(ctx context.Context, k api.Kernel) error {
	if p.kv == nil {
		if svc, ok := k.Registry().Lookup("kv"); ok {
			if kv, ok := svc.(api.KVService); ok {
				p.kv = kv
			}
		}
	}
	if p.reg == nil {
		if svc, ok := k.Registry().Lookup("operation"); ok {
			if reg, ok := svc.(api.OperationRegistry); ok {
				p.reg = reg
			}
		}
	}
	svc := p.Service()
	if p.kv != nil && svc.kv == nil {
		svc.kv = p.kv
	}
	if p.reg != nil && svc.reg == nil {
		svc.reg = p.reg
	}
	if err := svc.Load(ctx); err != nil {
		return err
	}
	return k.Registry().Provide("scheduler", api.SchedulerService(svc))
}
func (p *Plugin) Start(context.Context) error {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	go func() { _ = p.Service().Run(ctx, time.Second) }()
	return nil
}
func (p *Plugin) Stop(context.Context) error {
	if p.cancel != nil {
		p.cancel()
	}
	return nil
}
func (p *Plugin) Health() api.Health { return api.Health{Status: "ok"} }

var _ api.PluginWithOptionalDependencies = (*Plugin)(nil)
