package search

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"sync"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// hnswConfig controls the HNSW graph parameters, ported from v1's
// pkg/kg/hnsw.go HNSWConfig.
type hnswConfig struct {
	Dimension      int
	M              int // max connections per layer
	EfConstruction int // beam width during insertion
	EfSearch       int // beam width during search
}

func (c *hnswConfig) defaults() {
	if c.M <= 0 {
		c.M = 16
	}
	if c.EfConstruction <= 0 {
		c.EfConstruction = 200
	}
	if c.EfSearch <= 0 {
		c.EfSearch = 50
	}
}

type hnswNode struct {
	id      string
	vector  []float32
	friends [][]string // friends[layer] = neighbor IDs
}

type hnswMeta struct {
	EntryPoint string `json:"entry_point"`
	MaxLevel   int    `json:"max_level"`
	NodeCount  int    `json:"node_count"`
	Dimension  int    `json:"dimension"`
}

const (
	vecMetaKey    = "search/vec/meta"
	vecVectorPfx  = "search/vec/vec/"
	vecAdjacency  = "search/vec/adj/"
	vecMetaDocPfx = "search/vec/meta_doc/"
)

// vectorIndex is a real multi-layer HNSW graph, ported from v1's
// pkg/kg/hnsw.go HNSWIndex, persisted through api.KVService instead of
// v1's internal Store interface.
// hnswState is one tenant's graph. KV keys were tenant-scoped but the
// in-memory graph was process-global, leaking nodes across tenants.
type hnswState struct {
	mu         sync.RWMutex
	nodes      map[string]*hnswNode
	entryPoint string
	maxLevel   int
	nodeCount  int
	dimension  int
	metaLoaded bool
}

type vectorIndex struct {
	kv     api.KVService
	config hnswConfig
	ml     float64
	rng    *rand.Rand
	rngMu  sync.Mutex

	*hnswState // no-tenant (global) state
	statesMu   sync.Mutex
	states     map[string]*hnswState
}

func (idx *vectorIndex) stateFor(ctx context.Context) *hnswState {
	tenant, ok := api.TenantFromContext(ctx)
	if !ok || tenant == "" {
		return idx.hnswState
	}
	idx.statesMu.Lock()
	defer idx.statesMu.Unlock()
	st, ok := idx.states[tenant]
	if !ok {
		st = &hnswState{nodes: make(map[string]*hnswNode), dimension: idx.config.Dimension}
		idx.states[tenant] = st
	}
	return st
}

func validateVector(vec []float32) error {
	var norm float64
	for _, v := range vec {
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("search: vector contains NaN/Inf")
		}
		norm += f * f
	}
	if norm == 0 {
		return fmt.Errorf("search: zero vector has no direction")
	}
	return nil
}

func newVectorIndex(kv api.KVService, cfg hnswConfig) *vectorIndex {
	cfg.defaults()
	if cfg.Dimension <= 0 {
		cfg.Dimension = 128
	}
	return &vectorIndex{
		kv:        kv,
		config:    cfg,
		ml:        1.0 / math.Log(float64(cfg.M)),
		rng:       rand.New(rand.NewSource(time.Now().UnixNano())),
		hnswState: &hnswState{nodes: make(map[string]*hnswNode), dimension: cfg.Dimension},
		states:    make(map[string]*hnswState),
	}
}

func (idx *vectorIndex) loadMeta(ctx context.Context) error {
	st := idx.stateFor(ctx)
	st.mu.Lock()
	defer st.mu.Unlock()
	return idx.ensureMetaLocked(ctx, st)
}

// ensureMetaLocked lazily loads persisted meta for this tenant once.
// Caller holds st.mu.
func (idx *vectorIndex) ensureMetaLocked(ctx context.Context, st *hnswState) error {
	if st.metaLoaded {
		return nil
	}
	data, found, err := idx.kv.Get(ctx, vecMetaKey)
	if err != nil {
		return err
	}
	st.metaLoaded = true
	if !found {
		return nil
	}
	var meta hnswMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return fmt.Errorf("decode hnsw meta: %w", err)
	}
	// Only adopt persisted state if nothing newer is in memory.
	if st.nodeCount == 0 {
		st.entryPoint = meta.EntryPoint
		st.maxLevel = meta.MaxLevel
		st.nodeCount = meta.NodeCount
	}
	if meta.Dimension > 0 {
		st.dimension = meta.Dimension
	}
	return nil
}

func (idx *vectorIndex) saveMeta(ctx context.Context, st *hnswState) error {
	meta := hnswMeta{
		EntryPoint: st.entryPoint,
		MaxLevel:   st.maxLevel,
		NodeCount:  st.nodeCount,
		Dimension:  st.dimension,
	}
	data, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return idx.kv.Put(ctx, vecMetaKey, data)
}

func (idx *vectorIndex) randomLevel() int {
	idx.rngMu.Lock()
	defer idx.rngMu.Unlock()
	level := 0
	for idx.rng.Float64() < 1.0/float64(idx.config.M) && level < 32 {
		level++
	}
	return level
}

// Upsert inserts a new vector, or replaces an existing one (delete +
// reinsert — simple, correct, not optimized for high-churn workloads).
func (idx *vectorIndex) Upsert(ctx context.Context, id string, vec []float32, meta map[string]any) error {
	if id == "" {
		return fmt.Errorf("search: vector id must not be empty")
	}
	if err := validateVector(vec); err != nil {
		return err
	}
	st := idx.stateFor(ctx)
	st.mu.Lock()
	if err := idx.ensureMetaLocked(ctx, st); err != nil {
		st.mu.Unlock()
		return err
	}
	dim := st.dimension
	_, exists := st.nodes[id]
	st.mu.Unlock()
	if len(vec) != dim {
		return fmt.Errorf("search: vector dimension %d != expected %d", len(vec), dim)
	}
	if !exists {
		if _, found, err := idx.kv.Get(ctx, vecVectorPfx+id); err != nil {
			return err
		} else if found {
			exists = true
		}
	}
	if exists {
		if err := idx.Delete(ctx, id); err != nil {
			return fmt.Errorf("search: upsert replace of %q: %w", id, err)
		}
	}
	if meta != nil {
		data, err := json.Marshal(meta)
		if err != nil {
			return fmt.Errorf("search: encode vector meta for %q: %w", id, err)
		}
		if err := idx.kv.Put(ctx, vecMetaDocPfx+id, data); err != nil {
			return err
		}
	}
	// Copy: caller mutation must not corrupt the graph.
	return idx.insert(ctx, st, id, append([]float32(nil), vec...))
}

func (idx *vectorIndex) insert(ctx context.Context, st *hnswState, chunkID string, vector []float32) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := idx.ensureMetaLocked(ctx, st); err != nil {
		return err
	}
	level := idx.randomLevel()
	node := &hnswNode{id: chunkID, vector: vector, friends: make([][]string, level+1)}
	if err := idx.persistVector(ctx, chunkID, vector); err != nil {
		return err
	}
	if st.nodeCount == 0 {
		st.nodes[chunkID] = node
		st.entryPoint = chunkID
		st.maxLevel = level
		st.nodeCount = 1
		if err := idx.persistAdjacency(ctx, chunkID, node.friends); err != nil {
			return err
		}
		return idx.saveMeta(ctx, st)
	}
	if err := idx.ensureLoaded(ctx, st, st.entryPoint); err != nil {
		return err
	}
	ep := st.entryPoint
	for l := st.maxLevel; l > level; l-- {
		ep = idx.greedyClosest(ctx, st, vector, ep, l)
	}
	touched := map[string]*hnswNode{}
	for l := min(level, st.maxLevel); l >= 0; l-- {
		neighbors := idx.searchLayer(ctx, st, vector, ep, idx.config.EfConstruction, l)
		if len(neighbors) > idx.config.M {
			neighbors = neighbors[:idx.config.M]
		}
		node.friends[l] = make([]string, len(neighbors))
		for i, n := range neighbors {
			node.friends[l][i] = n.id
		}
		for _, neighbor := range neighbors {
			nNode, err := idx.getNode(ctx, st, neighbor.id)
			if err != nil {
				continue
			}
			if l < len(nNode.friends) {
				nNode.friends[l] = append(nNode.friends[l], chunkID)
				if len(nNode.friends[l]) > idx.config.M*2 {
					nNode.friends[l] = idx.pruneNeighbors(ctx, st, nNode.vector, nNode.friends[l], idx.config.M)
				}
				touched[nNode.id] = nNode
			}
		}
		if len(neighbors) > 0 {
			ep = neighbors[0].id
		}
	}
	st.nodes[chunkID] = node
	st.nodeCount++
	if level > st.maxLevel {
		st.maxLevel = level
		st.entryPoint = chunkID
	}
	// Persist adjacency for the new node AND every modified neighbor
	// before meta: a restart must recover the graph, not just the entry
	// point (previously adjacency was never written on insert).
	if err := idx.persistAdjacency(ctx, chunkID, node.friends); err != nil {
		return err
	}
	for _, nNode := range touched {
		if err := idx.persistAdjacency(ctx, nNode.id, nNode.friends); err != nil {
			return err
		}
	}
	return idx.saveMeta(ctx, st)
}

// Search performs HNSW greedy-descent + beam search for k nearest
// neighbors by cosine similarity.
func (idx *vectorIndex) Search(ctx context.Context, query []float32, k int) ([]api.SearchHit, error) {
	if k < 0 {
		return nil, fmt.Errorf("search: k must not be negative (got %d)", k)
	}
	if k == 0 {
		return nil, nil
	}
	if err := validateVector(query); err != nil {
		return nil, err
	}
	st := idx.stateFor(ctx)
	// Write lock: loadNode mutates the node cache. (Previously RLock +
	// map write = data race / concurrent map write panic.)
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := idx.ensureMetaLocked(ctx, st); err != nil {
		return nil, err
	}
	if len(query) != st.dimension {
		return nil, fmt.Errorf("search: query dimension %d != expected %d", len(query), st.dimension)
	}
	if st.nodeCount == 0 || st.entryPoint == "" {
		return nil, nil
	}
	if err := idx.ensureLoaded(ctx, st, st.entryPoint); err != nil {
		return nil, err
	}
	ep := st.entryPoint
	for l := st.maxLevel; l > 0; l-- {
		ep = idx.greedyClosest(ctx, st, query, ep, l)
	}
	ef := idx.config.EfSearch
	if k > ef {
		ef = k
	}
	results := idx.searchLayer(ctx, st, query, ep, ef, 0)
	if len(results) > k {
		results = results[:k]
	}
	hits := make([]api.SearchHit, len(results))
	for i, r := range results {
		hits[i] = api.SearchHit{Key: r.id, Score: r.dist}
	}
	return hits, nil
}

// Delete removes a node, repairing and persisting neighbor lists.
func (idx *vectorIndex) Delete(ctx context.Context, chunkID string) error {
	st := idx.stateFor(ctx)
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := idx.ensureMetaLocked(ctx, st); err != nil {
		return err
	}
	node, err := idx.getNode(ctx, st, chunkID)
	if err != nil || node == nil {
		return nil // absent: idempotent
	}
	for l := 0; l < len(node.friends); l++ {
		for _, friendID := range node.friends[l] {
			if fn, err := idx.getNode(ctx, st, friendID); err == nil && fn != nil && l < len(fn.friends) {
				fn.friends[l] = removeString(fn.friends[l], chunkID)
				if err := idx.persistAdjacency(ctx, fn.id, fn.friends); err != nil {
					return err
				}
			}
		}
	}
	delete(st.nodes, chunkID)
	if st.nodeCount > 0 {
		st.nodeCount--
	}
	for _, key := range []string{vecVectorPfx + chunkID, vecAdjacency + chunkID, vecMetaDocPfx + chunkID} {
		if err := idx.kv.Delete(ctx, key); err != nil {
			return err
		}
	}
	if st.entryPoint == chunkID {
		st.entryPoint = ""
		st.maxLevel = 0
		for id, n := range st.nodes {
			if level := len(n.friends) - 1; st.entryPoint == "" || level > st.maxLevel {
				st.entryPoint = id
				st.maxLevel = max(level, 0)
			}
		}
		if st.entryPoint == "" && st.nodeCount > 0 {
			// Remaining nodes exist only in KV: find one.
			items, _, err := idx.kv.Scan(ctx, vecVectorPfx, 1, "")
			if err != nil {
				return err
			}
			for fullKey := range items {
				id := fullKey[len(vecVectorPfx):]
				if n, err := idx.loadNode(ctx, st, id); err == nil {
					st.entryPoint = id
					st.maxLevel = max(len(n.friends)-1, 0)
				}
			}
		}
	}
	return idx.saveMeta(ctx, st)
}

// --- internal helpers ---

type hnswCandidate struct {
	id   string
	dist float64 // cosine similarity, higher = more similar
}

func (idx *vectorIndex) greedyClosest(ctx context.Context, st *hnswState, query []float32, epID string, level int) string {
	best := epID
	bestNode, err := idx.getNode(ctx, st, epID)
	if err != nil {
		return epID
	}
	bestDist := cosineSimilarity(query, bestNode.vector)

	changed := true
	for changed {
		changed = false
		node, err := idx.getNode(ctx, st, best)
		if err != nil || level >= len(node.friends) {
			break
		}
		for _, friendID := range node.friends[level] {
			fn, err := idx.getNode(ctx, st, friendID)
			if err != nil {
				continue
			}
			d := cosineSimilarity(query, fn.vector)
			if d > bestDist {
				bestDist = d
				best = friendID
				changed = true
			}
		}
	}
	return best
}

func (idx *vectorIndex) searchLayer(ctx context.Context, st *hnswState, query []float32, epID string, ef int, level int) []hnswCandidate {
	visited := map[string]bool{epID: true}

	epNode, err := idx.getNode(ctx, st, epID)
	if err != nil {
		return nil
	}

	epDist := cosineSimilarity(query, epNode.vector)
	candidates := []hnswCandidate{{id: epID, dist: epDist}}
	results := []hnswCandidate{{id: epID, dist: epDist}}

	for len(candidates) > 0 {
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].dist > candidates[j].dist })
		current := candidates[0]
		candidates = candidates[1:]

		worstResult := results[len(results)-1].dist
		if current.dist < worstResult && len(results) >= ef {
			break
		}

		cNode, err := idx.getNode(ctx, st, current.id)
		if err != nil || level >= len(cNode.friends) {
			continue
		}

		for _, friendID := range cNode.friends[level] {
			if visited[friendID] {
				continue
			}
			visited[friendID] = true

			fn, err := idx.getNode(ctx, st, friendID)
			if err != nil {
				continue
			}
			d := cosineSimilarity(query, fn.vector)

			if len(results) < ef || d > results[len(results)-1].dist {
				candidates = append(candidates, hnswCandidate{id: friendID, dist: d})
				results = append(results, hnswCandidate{id: friendID, dist: d})
				sort.Slice(results, func(i, j int) bool { return results[i].dist > results[j].dist })
				if len(results) > ef {
					results = results[:ef]
				}
			}
		}
	}

	return results
}

func (idx *vectorIndex) pruneNeighbors(ctx context.Context, st *hnswState, nodeVec []float32, friendIDs []string, maxM int) []string {
	type scored struct {
		id   string
		dist float64
	}
	var scoredFriends []scored
	for _, fid := range friendIDs {
		fn, err := idx.getNode(ctx, st, fid)
		if err != nil {
			continue
		}
		scoredFriends = append(scoredFriends, scored{id: fid, dist: cosineSimilarity(nodeVec, fn.vector)})
	}
	sort.Slice(scoredFriends, func(i, j int) bool { return scoredFriends[i].dist > scoredFriends[j].dist })
	if len(scoredFriends) > maxM {
		scoredFriends = scoredFriends[:maxM]
	}
	result := make([]string, len(scoredFriends))
	for i, s := range scoredFriends {
		result[i] = s.id
	}
	return result
}

// getNode assumes the caller holds st.mu (write lock: loadNode caches).
func (idx *vectorIndex) getNode(ctx context.Context, st *hnswState, id string) (*hnswNode, error) {
	if n, ok := st.nodes[id]; ok {
		return n, nil
	}
	return idx.loadNode(ctx, st, id)
}

func (idx *vectorIndex) ensureLoaded(ctx context.Context, st *hnswState, id string) error {
	if id == "" {
		return nil
	}
	if _, ok := st.nodes[id]; ok {
		return nil
	}
	_, err := idx.loadNode(ctx, st, id)
	return err
}

func (idx *vectorIndex) loadNode(ctx context.Context, st *hnswState, id string) (*hnswNode, error) {
	vecData, found, err := idx.kv.Get(ctx, vecVectorPfx+id)
	if err != nil {
		return nil, fmt.Errorf("search: load vector for %s: %w", id, err)
	}
	if !found {
		return nil, fmt.Errorf("search: no such vector node %s", id)
	}
	vec := decodeFloat32s(vecData)
	var friends [][]string
	adjData, adjFound, err := idx.kv.Get(ctx, vecAdjacency+id)
	if err != nil {
		return nil, fmt.Errorf("search: load adjacency for %s: %w", id, err)
	}
	if adjFound && len(adjData) > 0 {
		if err := json.Unmarshal(adjData, &friends); err != nil {
			return nil, fmt.Errorf("search: corrupt adjacency for %s: %w", id, err)
		}
	}
	node := &hnswNode{id: id, vector: vec, friends: friends}
	st.nodes[id] = node
	return node, nil
}

func (idx *vectorIndex) persistVector(ctx context.Context, id string, vec []float32) error {
	return idx.kv.Put(ctx, vecVectorPfx+id, encodeFloat32s(vec))
}

func (idx *vectorIndex) persistAdjacency(ctx context.Context, id string, friends [][]string) error {
	data, err := json.Marshal(friends)
	if err != nil {
		return err
	}
	return idx.kv.Put(ctx, vecAdjacency+id, data)
}

func encodeFloat32s(v []float32) []byte {
	buf := make([]byte, len(v)*4)
	for i, f := range v {
		binary.LittleEndian.PutUint32(buf[i*4:], math.Float32bits(f))
	}
	return buf
}

func decodeFloat32s(data []byte) []float32 {
	n := len(data) / 4
	v := make([]float32, n)
	for i := range n {
		v[i] = math.Float32frombits(binary.LittleEndian.Uint32(data[i*4:]))
	}
	return v
}

func cosineSimilarity(a, b []float32) float64 {
	if len(a) != len(b) || len(a) == 0 {
		return 0
	}
	var dot, normA, normB float64
	for i := range a {
		ai, bi := float64(a[i]), float64(b[i])
		dot += ai * bi
		normA += ai * ai
		normB += bi * bi
	}
	denom := math.Sqrt(normA) * math.Sqrt(normB)
	if denom == 0 {
		return 0
	}
	return dot / denom
}

func removeString(ss []string, target string) []string {
	out := ss[:0]
	for _, s := range ss {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

var _ api.VectorIndex = (*vectorIndex)(nil)
