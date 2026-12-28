package redisdata

import (
	"context"

	"github.com/oarkflow/velocity/v2/api"
)

func hashFieldKey(ctx context.Context, key, field string) []byte {
	return []byte(structPrefix(ctx, "hash", key) + "field/" + escapeSeg(field))
}
func hashPrefix(ctx context.Context, key string) []byte {
	return []byte(structPrefix(ctx, "hash", key) + "field/")
}

func (p *Plugin) HSet(ctx context.Context, key, field string, value []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, exists, err := p.checkTypeLocked(ctx, key, "hash")
	if err != nil {
		return err
	}
	ops := []api.BatchOp{{Entry: api.Entry{Key: hashFieldKey(ctx, key, field), Value: value}}}
	if !exists {
		ops = append(ops, registryOp(ctx, key, "hash", 0))
	}
	return p.storage.Batch(ctx, ops)
}

func (p *Plugin) HGet(ctx context.Context, key, field string) ([]byte, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, _, err := p.checkTypeLocked(ctx, key, "hash"); err != nil {
		return nil, false, err
	}
	return p.storage.Get(ctx, hashFieldKey(ctx, key, field))
}

func (p *Plugin) HDel(ctx context.Context, key, field string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, _, err := p.checkTypeLocked(ctx, key, "hash"); err != nil {
		return err
	}
	k := hashFieldKey(ctx, key, field)
	if _, ok, err := p.storage.Get(ctx, k); err != nil {
		return err
	} else if !ok {
		return nil
	}
	ops := []api.BatchOp{{Delete: true, Entry: api.Entry{Key: k}}}
	if n, err := p.countPrefix(ctx, hashPrefix(ctx, key)); err != nil {
		return err
	} else if n == 1 {
		ops = append(ops, registryDeleteOp(ctx, key))
	}
	return p.storage.Batch(ctx, ops)
}

func (p *Plugin) HGetAll(ctx context.Context, key string) (map[string][]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, _, err := p.checkTypeLocked(ctx, key, "hash"); err != nil {
		return nil, err
	}
	it, err := p.storage.Scan(ctx, hashPrefix(ctx, key))
	if err != nil {
		return nil, err
	}
	defer it.Close()
	prefixLen := len(hashPrefix(ctx, key))
	out := make(map[string][]byte)
	for it.Next() {
		field := string(unescapeBytes(it.Key()[prefixLen:]))
		out[field] = append([]byte(nil), it.Value()...)
	}
	return out, it.Err()
}

func (p *Plugin) HLen(ctx context.Context, key string) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, _, err := p.checkTypeLocked(ctx, key, "hash"); err != nil {
		return 0, err
	}
	return p.countPrefix(ctx, hashPrefix(ctx, key))
}
