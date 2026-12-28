package kernel

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/oarkflow/velocity/v2/api"
)

// PluginSpec is one entry in a Manifest: which plugin, whether it's
// enabled, and its scoped config. Config values come in as decoded `any`
// (string/int/float64/bool/map/slice/json.Number depending on the
// loader); the typed PluginConfig accessors and the schema validator
// handle the numeric conversions so plugin authors don't have to.
type PluginSpec struct {
	Name    string         `json:"name" bcl:",id"`
	Enabled bool           `json:"enabled" bcl:"enabled"`
	Config  map[string]any `json:"config" bcl:"config"`
}

// Manifest is the full set of plugins a velocityd instance should load.
// The BCL file loader lives in kernel/manifestbcl so the kernel itself
// stays dependency-free; embedders may also build a Manifest in code.
type Manifest struct {
	Plugins []PluginSpec `json:"plugins" bcl:"plugins,block"`
}

// Enabled returns the set of enabled plugin names (as written in the
// manifest; aliases are canonicalised by the kernel at Boot/Reload).
func (m Manifest) Enabled() map[string]bool {
	out := make(map[string]bool, len(m.Plugins))
	for _, p := range m.Plugins {
		if p.Enabled {
			out[p.Name] = true
		}
	}
	return out
}

// Validate checks manifest-internal consistency: every spec needs a
// name and no name may appear twice (duplicate blocks previously
// collapsed unpredictably).
func (m Manifest) Validate() error {
	seen := make(map[string]bool, len(m.Plugins))
	for _, p := range m.Plugins {
		if strings.TrimSpace(p.Name) == "" {
			return fmt.Errorf("kernel: manifest has a plugin block with an empty name")
		}
		if seen[p.Name] {
			return fmt.Errorf("kernel: manifest lists plugin %q more than once", p.Name)
		}
		seen[p.Name] = true
	}
	return nil
}

func (m Manifest) specFor(names ...string) (PluginSpec, bool) {
	for _, want := range names {
		for _, p := range m.Plugins {
			if p.Name == want {
				return p, true
			}
		}
	}
	return PluginSpec{}, false
}

// configStore is keyed by manifest spec name as written; lookups try
// canonical name then aliases, so plugin "mfa" reads block "auth-mfa".
type configStore struct {
	scoped map[string]map[string]any
}

func newConfigStore(m Manifest) *configStore {
	c := &configStore{scoped: make(map[string]map[string]any, len(m.Plugins))}
	for _, p := range m.Plugins {
		c.scoped[p.Name] = p.Config
	}
	return c
}

func (c *configStore) get(names ...string) map[string]any {
	for _, n := range names {
		if data, ok := c.scoped[n]; ok {
			return data
		}
	}
	return nil
}

// hostConfig is the unrestricted ConfigProvider the host gets from
// Kernel.Config(). Plugins get a capability-scoped provider instead.
type hostConfig struct{ k *Kernel }

func (h hostConfig) Scoped(pluginName string) api.PluginConfig {
	k := h.k
	k.mu.RLock()
	store := k.cfg
	k.mu.RUnlock()
	names := []string{pluginName}
	if canonical, ok := k.canonicalName(pluginName); ok && canonical != pluginName {
		names = append(names, canonical)
	}
	if desc, ok := k.descriptorFor(pluginName); ok {
		names = append(names, desc.Aliases...)
	}
	return &pluginConfig{plugin: pluginName, data: store.get(names...), log: k.log}
}

var _ api.ConfigProvider = hostConfig{}

// pluginConfig accessors return the default only when the key is
// absent; a present key of the wrong type panics when a schema
// declares it (Boot/Reload validation normally catches it first) and
// logs a warning otherwise — never a silent default.
type pluginConfig struct {
	plugin string
	data   map[string]any
	schema *api.ConfigSchema
	log    api.Logger
}

func (p *pluginConfig) Raw() map[string]any { return deepCopyMap(p.data) }

func deepCopyMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = deepCopyValue(v)
	}
	return out
}

func deepCopyValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return deepCopyMap(t)
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = deepCopyValue(e)
		}
		return out
	default:
		return v
	}
}

func (p *pluginConfig) wrongType(key string, want api.ConfigFieldType, got any) {
	if p.schema != nil {
		if _, declared := p.schema.Fields[key]; declared {
			panic(fmt.Sprintf("kernel: plugin %q config key %q: want %s, got %T (%v)", p.plugin, key, want, got, got))
		}
	}
	if p.log != nil {
		p.log.Warn("config value has wrong type, using default", "plugin", p.plugin, "key", key, "want", string(want), "got", fmt.Sprintf("%T", got))
	}
}

func (p *pluginConfig) String(key, def string) string {
	if v, ok := p.data[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
		p.wrongType(key, api.ConfigString, v)
	}
	return def
}

func (p *pluginConfig) Int(key string, def int) int {
	if v, ok := p.data[key]; ok {
		if i, ok := asInt64(v); ok {
			return int(i)
		}
		p.wrongType(key, api.ConfigInt, v)
	}
	return def
}

func (p *pluginConfig) Bool(key string, def bool) bool {
	if v, ok := p.data[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
		p.wrongType(key, api.ConfigBool, v)
	}
	return def
}

func (p *pluginConfig) Duration(key string, def time.Duration) time.Duration {
	if v, ok := p.data[key]; ok {
		if d, ok := asDuration(v); ok {
			return d
		}
		p.wrongType(key, api.ConfigDuration, v)
	}
	return def
}

var _ api.PluginConfig = (*pluginConfig)(nil)

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint:
		if uint64(n) <= math.MaxInt64 {
			return int64(n), true
		}
	case uint64:
		if n <= math.MaxInt64 {
			return int64(n), true
		}
	case float32:
		return floatToInt64(float64(n))
	case float64:
		return floatToInt64(n)
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
	}
	return 0, false
}

func floatToInt64(f float64) (int64, bool) {
	if f != math.Trunc(f) || f > math.MaxInt64 || f < math.MinInt64 {
		return 0, false
	}
	return int64(f), true
}

func asFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		if i, ok := asInt64(v); ok {
			return float64(i), true
		}
	}
	return 0, false
}

// asDuration accepts a duration string ("30s") or a number of
// nanoseconds (prefer strings in manifests).
func asDuration(v any) (time.Duration, bool) {
	switch d := v.(type) {
	case string:
		parsed, err := time.ParseDuration(d)
		return parsed, err == nil
	case time.Duration:
		return d, true
	default:
		if i, ok := asInt64(v); ok {
			return time.Duration(i), true
		}
	}
	return 0, false
}

// validateConfig checks config against schema: unknown keys and
// wrong-typed values are errors. "_"-prefixed keys are annotations.
func validateConfig(plugin string, schema *api.ConfigSchema, data map[string]any) error {
	if schema == nil {
		return nil
	}
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if strings.HasPrefix(key, "_") {
			continue
		}
		field, declared := schema.Fields[key]
		if !declared {
			if schema.AllowUnknown {
				continue
			}
			return fmt.Errorf("kernel: plugin %q config has unknown key %q (declared keys: %s)", plugin, key, declaredKeys(schema))
		}
		if err := checkConfigValue(plugin, key, field.Type, data[key]); err != nil {
			return err
		}
	}
	for key, field := range schema.Fields {
		if field.Required {
			if _, ok := data[key]; !ok {
				return fmt.Errorf("kernel: plugin %q config is missing required key %q", plugin, key)
			}
		}
	}
	return nil
}

func declaredKeys(schema *api.ConfigSchema) string {
	keys := make([]string, 0, len(schema.Fields))
	for k := range schema.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return "none"
	}
	return strings.Join(keys, ", ")
}

func checkConfigValue(plugin, key string, want api.ConfigFieldType, v any) error {
	ok := true
	switch want {
	case api.ConfigAny, "":
	case api.ConfigString:
		_, ok = v.(string)
	case api.ConfigBool:
		_, ok = v.(bool)
	case api.ConfigInt:
		_, ok = asInt64(v)
	case api.ConfigFloat:
		_, ok = asFloat64(v)
	case api.ConfigDuration:
		_, ok = asDuration(v)
	case api.ConfigList:
		_, ok = v.([]any)
		if !ok {
			switch v.(type) {
			case []string, []int, []float64, []bool, []map[string]any:
				ok = true
			}
		}
	case api.ConfigMap:
		_, ok = v.(map[string]any)
	default:
		return fmt.Errorf("kernel: plugin %q config key %q declares unknown schema type %q", plugin, key, want)
	}
	if !ok {
		return fmt.Errorf("kernel: plugin %q config key %q: want %s, got %T (%v)", plugin, key, want, v, v)
	}
	return nil
}

// schemaFromLoose converts map[string]any schemas (key -> type name
// or example value) into a typed ConfigSchema.
func schemaFromLoose(m map[string]any) *api.ConfigSchema {
	if m == nil {
		return nil
	}
	schema := &api.ConfigSchema{Fields: make(map[string]api.ConfigField, len(m))}
	for key, v := range m {
		field := api.ConfigField{Type: api.ConfigAny}
		switch t := v.(type) {
		case string:
			switch api.ConfigFieldType(t) {
			case api.ConfigString, api.ConfigInt, api.ConfigFloat, api.ConfigBool,
				api.ConfigDuration, api.ConfigList, api.ConfigMap, api.ConfigAny:
				field.Type = api.ConfigFieldType(t)
			default:
				field.Type = api.ConfigString
			}
		case bool:
			field.Type = api.ConfigBool
		case int, int64, json.Number:
			field.Type = api.ConfigInt
		case float64, float32:
			field.Type = api.ConfigFloat
		case []any:
			field.Type = api.ConfigList
		case map[string]any:
			field.Type = api.ConfigMap
		case time.Duration:
			field.Type = api.ConfigDuration
		case api.ConfigField:
			field = t
		case api.ConfigFieldType:
			field.Type = t
		}
		schema.Fields[key] = field
	}
	return schema
}

func mergeSchemas(base, overlay *api.ConfigSchema) *api.ConfigSchema {
	if base == nil {
		return overlay
	}
	if overlay == nil {
		return base
	}
	out := &api.ConfigSchema{
		Fields:       make(map[string]api.ConfigField, len(base.Fields)+len(overlay.Fields)),
		AllowUnknown: base.AllowUnknown || overlay.AllowUnknown,
	}
	for k, v := range base.Fields {
		out.Fields[k] = v
	}
	for k, v := range overlay.Fields {
		out.Fields[k] = v
	}
	return out
}
