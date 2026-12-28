package redisdata

import (
	"context"

	"github.com/oarkflow/velocity/v2/api"
)

func setMemberKey(ctx context.Context, key string, member []byte) []byte {
	return append([]byte(structPrefix(ctx, "set", key)+"member/"), escapeBytes(member)...)
}
func setPrefix(ctx context.Context, key string) []byte {
	return []byte(structPrefix(ctx, "set", key) + "member/")
}

func (p *Plugin) SAdd(ctx context.Context, key string, members ...[]byte) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, exists, err := p.checkTypeLocked(ctx, key, "set")
	if err != nil {
		return 0, err
	}
	var ops []api.BatchOp
	var added int64
	seen := map[string]bool{}
	for _, m := range members {
		if seen[string(m)] {
			continue
		}
		seen[string(m)] = true
		k := setMemberKey(ctx, key, m)
		if _, ok, err := p.storage.Get(ctx, k); err != nil {
			return 0, err
		} else if ok {
			continue
		}
		ops = append(ops, api.BatchOp{Entry: api.Entry{Key: k, Value: []byte{1}}})
		added++
	}
	if added > 0 && !exists {
		ops = append(ops, registryOp(ctx, key, "set", 0))
	}
	if len(ops) > 0 {
		if err := p.storage.Batch(ctx, ops); err != nil {
			return 0, err
		}
	}
	return added, nil
}

func (p *Plugin) SRem(ctx context.Context, key string, members ...[]byte) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, _, err := p.checkTypeLocked(ctx, key, "set"); err != nil {
		return 0, err
	}
	var ops []api.BatchOp
	var removed int64
	seen := map[string]bool{}
	for _, m := range members {
		if seen[string(m)] {
			continue
		}
		seen[string(m)] = true
		k := setMemberKey(ctx, key, m)
		if _, ok, err := p.storage.Get(ctx, k); err != nil {
			return 0, err
		} else if !ok {
			continue
		}
		ops = append(ops, api.BatchOp{Delete: true, Entry: api.Entry{Key: k}})
		removed++
	}
	if removed > 0 {
		card, err := p.countPrefix(ctx, setPrefix(ctx, key))
		if err != nil {
			return 0, err
		}
		if card-removed == 0 {
			ops = append(ops, registryDeleteOp(ctx, key))
		}
		if err := p.storage.Batch(ctx, ops); err != nil {
			return 0, err
		}
	}
	return removed, nil
}

func (p *Plugin) SMembers(ctx context.Context, key string) ([][]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, _, err := p.checkTypeLocked(ctx, key, "set"); err != nil {
		return nil, err
	}
	it, err := p.storage.Scan(ctx, setPrefix(ctx, key))
	if err != nil {
		return nil, err
	}
	defer it.Close()
	prefixLen := len(setPrefix(ctx, key))
	out := [][]byte{}
	for it.Next() {
		out = append(out, unescapeBytes(it.Key()[prefixLen:]))
	}
	return out, it.Err()
}

func (p *Plugin) SIsMember(ctx context.Context, key string, member []byte) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, _, err := p.checkTypeLocked(ctx, key, "set"); err != nil {
		return false, err
	}
	_, ok, err := p.storage.Get(ctx, setMemberKey(ctx, key, member))
	return ok, err
}

func (p *Plugin) SCard(ctx context.Context, key string) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, _, err := p.checkTypeLocked(ctx, key, "set"); err != nil {
		return 0, err
	}
	return p.countPrefix(ctx, setPrefix(ctx, key))
}
