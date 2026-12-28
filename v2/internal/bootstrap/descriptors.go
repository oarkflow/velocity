package bootstrap

import (
	"github.com/oarkflow/velocity/v2/api"
	authjwt "github.com/oarkflow/velocity/v2/plugins/auth-jwt"
	authldap "github.com/oarkflow/velocity/v2/plugins/auth-ldap"
	authmfa "github.com/oarkflow/velocity/v2/plugins/auth-mfa"
	authoidc "github.com/oarkflow/velocity/v2/plugins/auth-oidc"
	authsts "github.com/oarkflow/velocity/v2/plugins/auth-sts"
	"github.com/oarkflow/velocity/v2/plugins/backup"
	"github.com/oarkflow/velocity/v2/plugins/compliance"
	"github.com/oarkflow/velocity/v2/plugins/configio"
	cryptofips "github.com/oarkflow/velocity/v2/plugins/crypto-fips"
	cryptoxchacha "github.com/oarkflow/velocity/v2/plugins/crypto-xchacha"
	"github.com/oarkflow/velocity/v2/plugins/document"
	"github.com/oarkflow/velocity/v2/plugins/envelope"
	"github.com/oarkflow/velocity/v2/plugins/erasure"
	"github.com/oarkflow/velocity/v2/plugins/extractor"
	"github.com/oarkflow/velocity/v2/plugins/iam"
	"github.com/oarkflow/velocity/v2/plugins/kv"
	"github.com/oarkflow/velocity/v2/plugins/lock"
	"github.com/oarkflow/velocity/v2/plugins/metrics"
	"github.com/oarkflow/velocity/v2/plugins/notifications"
	"github.com/oarkflow/velocity/v2/plugins/object"
	"github.com/oarkflow/velocity/v2/plugins/operation"
	"github.com/oarkflow/velocity/v2/plugins/pubsub"
	"github.com/oarkflow/velocity/v2/plugins/queue"
	"github.com/oarkflow/velocity/v2/plugins/raft"
	"github.com/oarkflow/velocity/v2/plugins/redisdata"
	"github.com/oarkflow/velocity/v2/plugins/replication"
	"github.com/oarkflow/velocity/v2/plugins/resp"
	"github.com/oarkflow/velocity/v2/plugins/sandbox"
	"github.com/oarkflow/velocity/v2/plugins/scheduler"
	"github.com/oarkflow/velocity/v2/plugins/search"
	"github.com/oarkflow/velocity/v2/plugins/secret"
	"github.com/oarkflow/velocity/v2/plugins/sql"
	storagelsm "github.com/oarkflow/velocity/v2/plugins/storage-lsm"
	storagemem "github.com/oarkflow/velocity/v2/plugins/storage-mem"
	"github.com/oarkflow/velocity/v2/plugins/subprocess"
	"github.com/oarkflow/velocity/v2/plugins/tenancy"
	"github.com/oarkflow/velocity/v2/plugins/tracing"
	"github.com/oarkflow/velocity/v2/plugins/transaction"
	"github.com/oarkflow/velocity/v2/plugins/wasmactivity"
	"github.com/oarkflow/velocity/v2/plugins/web"
	"github.com/oarkflow/velocity/v2/plugins/webhook"
	"github.com/oarkflow/velocity/v2/plugins/workflow"
)

// descriptors declares every built-in plugin: identity, provided
// services, service capability grant, strict config schema, and the
// factory the kernel uses for registry boot/reload. New built-in
// plugins add one entry here; third-party plugins self-register from
// their own package init() and need only a blank import in cmd.
//
// Config schemas are strict (unknown key / wrong type = boot error).
// A plugin that grows a config key must declare it here or via its
// own Descriptor()/ConfigSchema() method.
func descriptors() []api.Descriptor {
	return []api.Descriptor{
		{
			Name: "storage-lsm", APIVersion: api.PluginAPIVersion,
			Description:  "LSM storage backend (service \"storage\")",
			Provides:     provides("storage"),
			ConfigSchema: schema("dir:string", "always_sync:bool", "fsync_mode:string", "commit_interval:duration", "checkpoint_interval:duration", "reap_interval:duration", "flush_threshold_bytes:int", "compaction_threshold:int", "block_cache_bytes:int", "compression:string", "require_dir:bool", "allow_temp_dir:bool"),
			Factory:      factory(func(map[string]bool) api.Plugin { return storagelsm.New() }),
		},
		{
			Name: "storage-mem", APIVersion: api.PluginAPIVersion,
			Description:  "In-memory storage backend (service \"storage\")",
			Provides:     provides("storage"),
			ConfigSchema: schema("max_keys:int", "max_bytes:int"),
			Factory:      factory(func(map[string]bool) api.Plugin { return storagemem.New() }),
		},
		{
			Name: "crypto-xchacha", APIVersion: api.PluginAPIVersion,
			Description:  "XChaCha20-Poly1305 crypto provider (service \"crypto\")",
			Provides:     provides("crypto"),
			ConfigSchema: schema("enabled:bool", "key:string", "key_file:string", "keys_dir:string", "ephemeral_key:bool", "allow_ephemeral_key:bool"),
			Factory:      factory(func(map[string]bool) api.Plugin { return cryptoxchacha.New() }),
		},
		{
			Name: "crypto-fips", APIVersion: api.PluginAPIVersion,
			Description:  "AES-256-GCM + PBKDF2 crypto provider (service \"crypto\")",
			Provides:     provides("crypto"),
			ConfigSchema: schema("enabled:bool", "key:string", "password:string", "salt:string", "pbkdf2_iterations:int", "key_file:string", "keys_dir:string", "ephemeral_key:bool", "allow_ephemeral_key:bool"),
			Factory:      factory(func(map[string]bool) api.Plugin { return cryptofips.New() }),
		},
		{
			Name: "kv", APIVersion: api.PluginAPIVersion,
			Description:      "Key-value service",
			Provides:         provides("kv"),
			OptionalServices: []string{"crypto", "tenancy", "tracing"},
			ConfigSchema:     schema("encrypt:bool"),
			Factory:          factory(func(enabled map[string]bool) api.Plugin { return kv.New(storageDep(enabled)) }),
		},
		{
			Name: "object", APIVersion: api.PluginAPIVersion,
			Description:      "Object storage service",
			Provides:         provides("object"),
			OptionalServices: []string{"erasure", "crypto", "tracing"},
			ConfigSchema:     schema("encrypt:bool", "lifecycle_interval:duration", "use_erasure_for_large_objects:bool", "erasure_threshold_bytes:int"),
			Factory:          factory(func(enabled map[string]bool) api.Plugin { return object.New(storageDep(enabled)) }),
		},
		{
			Name: "auth-jwt", APIVersion: api.PluginAPIVersion,
			Description:  "JWT auth provider (service \"auth.jwt\")",
			Provides:     provides("auth.jwt"),
			ConfigSchema: schema("secret:string", "secret_file:string", "key_file:string", "keys_dir:string", "insecure_dev_mode:bool", "issuer:string", "audience:string", "token_ttl:duration", "ttl:duration"),
			Factory:      factory(func(map[string]bool) api.Plugin { return authjwt.New() }),
		},
		{
			Name: "auth-oidc", APIVersion: api.PluginAPIVersion,
			Description:  "OIDC auth provider (service \"auth.oidc\")",
			Provides:     provides("auth.oidc"),
			ConfigSchema: schema("provider_url:string", "client_id:string", "client_secret:string", "redirect_url:string", "role_mapping:map", "issuer:string", "audience:string", "allow_insecure_http:bool"),
			Factory:      factory(func(map[string]bool) api.Plugin { return authoidc.New() }),
		},
		{
			Name: "auth-ldap", APIVersion: api.PluginAPIVersion,
			Description:  "LDAP auth provider (service \"auth.ldap\")",
			Provides:     provides("auth.ldap"),
			ConfigSchema: schema("server_url:string", "bind_dn:string", "bind_password:string", "base_dn:string", "user_filter:string", "group_filter:string", "tls:bool", "tls_insecure:bool", "timeout:duration", "role_mapping:map"),
			Factory:      factory(func(map[string]bool) api.Plugin { return authldap.New() }),
		},
		{
			Name: "auth-sts", APIVersion: api.PluginAPIVersion,
			Description:      "STS temporary credentials (service \"auth.sts\")",
			Provides:         provides("auth.sts"),
			OptionalServices: []string{"auth.oidc", "auth.ldap"},
			ConfigSchema:     schema("role_mapping:any", "role_mappings:any", "trusted_roles:map", "trusted_role_arns:list", "trusted_principals:list", "allowed_policy_arns:list", "allow_direct_assume_role:bool"),
			Factory: factory(func(enabled map[string]bool) api.Plugin {
				return authsts.NewWithDeps(optionalDep(enabled, "auth-oidc"), optionalDep(enabled, "auth-ldap"))
			}),
		},
		{
			// Plugin Name() is "mfa"; manifests historically wrote
			// "auth-mfa", which now resolves via the alias instead of
			// failing boot with "not registered".
			Name: "mfa", Aliases: []string{"auth-mfa"}, APIVersion: api.PluginAPIVersion,
			Description:  "TOTP/HOTP MFA provider (service \"mfa\")",
			Provides:     provides("mfa"),
			ConfigSchema: schema("algorithm:string", "digits:int", "period:duration", "skew_steps:int"),
			Factory:      factory(func(enabled map[string]bool) api.Plugin { return authmfa.NewPlugin(storageDep(enabled)) }),
		},
		{
			Name: "compliance", APIVersion: api.PluginAPIVersion,
			Description:  "Compliance/audit observer",
			Provides:     provides("compliance"),
			ConfigSchema: schema("violation_webhook_url:string", "violation_webhook_rate_limit:int", "rules:list", "audit_hmac_key:string", "audit_key_file:string", "allow_private_violation_webhook:bool"),
			Factory:      factory(func(enabled map[string]bool) api.Plugin { return compliance.NewPlugin(storageDep(enabled)) }),
		},
		{
			Name: "metrics", APIVersion: api.PluginAPIVersion,
			Description:  "Metrics sink (service \"metrics\")",
			Provides:     provides("metrics"),
			ConfigSchema: schema(),
			Factory:      factory(func(map[string]bool) api.Plugin { return metrics.NewPlugin() }),
		},
		{
			Name: "secret", APIVersion: api.PluginAPIVersion,
			Description:  "Secret store (service \"secret\")",
			Provides:     provides("secret"),
			ConfigSchema: schema("key_file:string", "keys_dir:string", "ephemeral_key:bool", "allow_ephemeral_key:bool"),
			Factory: factory(func(enabled map[string]bool) api.Plugin {
				return secret.NewPlugin(storageDep(enabled), cryptoDep(enabled))
			}),
		},
		{
			Name: "replication", APIVersion: api.PluginAPIVersion,
			Description:          "Gossip membership + async replication (services \"cluster\", \"replication.transport\")",
			Provides:             provides("cluster", "replication.transport"),
			OptionalDependencies: []string{"kv", "object"},
			OptionalServices:     []string{"kv", "object"},
			ConfigSchema:         schema("node_id:string", "bind_addr:string", "seed:string", "heartbeat_interval:duration", "fail_after:duration", "enable_fanout:bool", "cluster_token:string", "allow_unauthenticated:bool", "allow_non_loopback:bool", "tls_cert_file:string", "tls_key_file:string", "tls_ca_file:string", "peers:list"),
			Factory:              factory(func(map[string]bool) api.Plugin { return replication.NewPlugin("", "", "") }),
		},
		{
			Name: "search", APIVersion: api.PluginAPIVersion,
			Description:  "Full-text/vector/graph/entity search",
			Provides:     provides("search.fulltext", "search.vector", "search.graph", "search.entities"),
			ConfigSchema: schema("vector_dimension:int", "hnsw_m:int", "hnsw_ef_construction:int", "hnsw_ef_search:int", "in_memory_index:bool", "entity_resolve_threshold:float"),
			Factory:      factory(func(map[string]bool) api.Plugin { return search.NewPlugin("kv") }),
		},
		{
			Name: "sql", APIVersion: api.PluginAPIVersion,
			Description:      "SQL engine over KV (service \"sql\")",
			Provides:         provides("sql"),
			OptionalServices: []string{"tracing"},
			ConfigSchema:     schema("max_rows:int", "statement_timeout:duration", "allow_ddl:bool"),
			Factory:          factory(func(map[string]bool) api.Plugin { return sql.NewPlugin("kv") }),
		},
		{
			Name: "web", APIVersion: api.PluginAPIVersion,
			Description:      "HTTP/S3 gateway (auth optional: disabling auth-jwt with web on must work)",
			OptionalServices: []string{"auth.jwt", "auth.oidc", "auth.ldap", "auth.sts", "mfa", "metrics", "tracing", "notifications", "compliance", "search.graph", "iam"},
			ConfigSchema:     schema("addr:string", "s3_access_key:string", "s3_secret_key:string", "tls_cert_file:string", "tls_key_file:string", "rate_limit_rps:int", "rate_limit_burst:int", "allow_unauthenticated:bool", "allow_non_loopback:bool", "require_auth:bool", "auth_required:bool", "trusted_proxies:list", "cors_origins:list", "max_body_bytes:int", "metrics_token:string"),
			Factory:          factory(func(map[string]bool) api.Plugin { return web.NewPlugin("kv", "object", "auth.jwt") }),
		},
		{
			Name: "backup", APIVersion: api.PluginAPIVersion,
			Description:  "HMAC-signed backup/restore (service \"backup\")",
			Provides:     provides("backup"),
			ConfigSchema: schema("hmac_key:string", "hmac_key_file:string", "backup_key:string", "allow_persisted_key:bool", "key_file:string", "keys_dir:string", "dir:string", "ephemeral_key:bool", "allow_ephemeral_key:bool"),
			Factory:      factory(func(enabled map[string]bool) api.Plugin { return backup.NewPlugin(storageDep(enabled)) }),
		},
		{
			Name: "envelope", APIVersion: api.PluginAPIVersion,
			Description:      "Envelope custody (service \"envelope\")",
			Provides:         provides("envelope"),
			OptionalServices: []string{"kv", "secret", "object"},
			ConfigSchema:     schema(),
			Factory: factory(func(enabled map[string]bool) api.Plugin {
				return envelope.NewPlugin(storageDep(enabled), cryptoDep(enabled))
			}),
		},
		{
			Name: "erasure", APIVersion: api.PluginAPIVersion,
			Description:  "Erasure coding shard store (service \"erasure\")",
			Provides:     provides("erasure"),
			ConfigSchema: schema("data_shards:int", "parity_shards:int", "scan_interval:duration", "dir:string"),
			Factory:      factory(func(enabled map[string]bool) api.Plugin { return erasure.NewPlugin(storageDep(enabled)) }),
		},
		{
			Name: "notifications", APIVersion: api.PluginAPIVersion,
			Description:  "Webhook notifications (service \"notifications\")",
			Provides:     provides("notifications"),
			ConfigSchema: schema("workers:int", "max_retry:int", "signing_secret:string", "allow_private_webhooks:bool", "allow_http_webhooks:bool", "webhook_url:string"),
			Factory:      factory(func(enabled map[string]bool) api.Plugin { return notifications.NewPlugin(storageDep(enabled)) }),
		},
		{
			Name: "lock", APIVersion: api.PluginAPIVersion,
			Description:  "Distributed lock (service \"lock\")",
			Provides:     provides("lock"),
			ConfigSchema: schema(),
			Factory:      factory(func(map[string]bool) api.Plugin { return lock.NewPlugin("kv") }),
		},
		{
			Name: "extractor", APIVersion: api.PluginAPIVersion,
			Description:  "Document text extractor (service \"extractor\")",
			Provides:     provides("extractor"),
			ConfigSchema: schema("max_input_mb:int", "max_output_chars:int", "max_decompressed_bytes:int"),
			Factory:      factory(func(map[string]bool) api.Plugin { return extractor.NewPlugin() }),
		},
		{
			Name: "iam", APIVersion: api.PluginAPIVersion,
			Description:  "IAM policies/keys (service \"iam\")",
			Provides:     provides("iam"),
			ConfigSchema: schema(),
			Factory:      factory(func(enabled map[string]bool) api.Plugin { return iam.NewPlugin(storageDep(enabled)) }),
		},
		{
			Name: "redisdata", APIVersion: api.PluginAPIVersion,
			Description:  "Redis data structures (list/set/hash/zset/pubsub services)",
			Provides:     provides("list", "set", "hash", "zset", "pubsub", "keyspace"),
			ConfigSchema: schema(),
			Factory:      factory(func(enabled map[string]bool) api.Plugin { return redisdata.NewPlugin(storageDep(enabled)) }),
		},
		{
			Name: "resp", APIVersion: api.PluginAPIVersion,
			Description:      "RESP2 wire-protocol server",
			OptionalServices: []string{"list", "set", "hash", "zset", "pubsub"},
			ConfigSchema:     schema("addr:string", "password:string", "auth_password:string", "allow_unauthenticated:bool", "allow_non_loopback:bool", "require_auth:bool", "tls_cert_file:string", "tls_key_file:string", "rate_limit_ops_per_sec:int", "rate_limit_burst:int", "max_connections:int", "max_bulk_bytes:int", "max_args:int", "username:string", "requirepass:string", "idle_timeout:duration"),
			Factory:          factory(func(map[string]bool) api.Plugin { return resp.NewPlugin("kv") }),
		},
		{
			Name: "document", APIVersion: api.PluginAPIVersion,
			Description:  "JSON document store (service \"document\")",
			Provides:     provides("document"),
			ConfigSchema: schema(),
			Factory:      factory(func(enabled map[string]bool) api.Plugin { return document.NewPlugin(storageDep(enabled)) }),
		},
		{
			Name: "configio", APIVersion: api.PluginAPIVersion,
			Description:  "Config import/export (service \"configio\")",
			Provides:     provides("configio"),
			ConfigSchema: schema(),
			Factory:      factory(func(map[string]bool) api.Plugin { return configio.NewPlugin("kv") }),
		},
		{
			Name: "sandbox", APIVersion: api.PluginAPIVersion,
			Description:  "Sandboxed subprocess execution (service \"sandbox\")",
			Provides:     provides("sandbox"),
			ConfigSchema: schema("allowed_commands:list", "allowed_workdir_roots:list", "default_timeout:duration", "default_max_output_bytes:int", "max_cpu_seconds:int", "max_memory_mb:int", "max_processes:int", "max_file_size_mb:int", "work_dir:string"),
			Factory:      factory(func(map[string]bool) api.Plugin { return sandbox.NewPlugin() }),
		},
		{
			Name: "tenancy", APIVersion: api.PluginAPIVersion,
			Description:  "Multi-tenancy (service \"tenancy\")",
			Provides:     provides("tenancy"),
			ConfigSchema: schema(),
			Factory:      factory(func(enabled map[string]bool) api.Plugin { return tenancy.NewPlugin(storageDep(enabled)) }),
		},
		{
			// OTel lives only behind this plugin: binaries that don't
			// import it (cmd/velocity-kv) ship no OTel/gRPC code.
			Name: "tracing", APIVersion: api.PluginAPIVersion,
			Description:  "OpenTelemetry tracing (service \"tracing\")",
			Provides:     provides("tracing"),
			ConfigSchema: schema("otlp_endpoint:string", "service_name:string", "sample_ratio:float", "sample_ratio_percent:int", "insecure:bool"),
			Factory:      factory(func(map[string]bool) api.Plugin { return tracing.NewPlugin() }),
		},
		{
			Name: "transaction", APIVersion: api.PluginAPIVersion,
			Description:      "Cross-plugin transactions (service \"transaction\")",
			Provides:         provides("transaction"),
			OptionalServices: []string{"kv", "secret"},
			ConfigSchema:     schema(),
			Factory:          factory(func(map[string]bool) api.Plugin { return transaction.NewPlugin() }),
		},
		{
			Name: "raft", APIVersion: api.PluginAPIVersion,
			Description:  "Raft consensus (service \"raft\")",
			Provides:     provides("raft"),
			ConfigSchema: schema("node_id:string", "bind_addr:string", "peers:list", "election_timeout_min:duration", "election_timeout_max:duration", "heartbeat_interval:duration", "cluster_token:string", "allow_unauthenticated:bool", "allow_non_loopback:bool", "tls_cert_file:string", "tls_key_file:string", "tls_ca_file:string", "data_dir:string"),
			Factory:      factory(func(enabled map[string]bool) api.Plugin { return raft.NewPlugin(storageDep(enabled)) }),
		},
		{
			Name: "operation", Version: "2.1.0", APIVersion: api.PluginAPIVersion,
			Description: "Typed operation registry + veto interceptors (service \"operation\")",
			Provides:    provides("operation"), OptionalDependencies: []string{"kv"}, OptionalServices: []string{"kv"},
			ConfigSchema: schema("quota_per_tenant_operation:int", "rate_limit_per_second:float"),
			Factory:      factory(func(map[string]bool) api.Plugin { return operation.New() }),
		},
		{
			Name: "workflow", Version: "2.1.0", APIVersion: api.PluginAPIVersion,
			Description: "BCL durable workflow/activity engine with saga compensation (service \"workflow\")",
			Provides:    provides("workflow"), Dependencies: []string{"operation"}, OptionalDependencies: []string{"kv"}, OptionalServices: []string{"kv", "operation"},
			ConfigSchema: schema(),
			Factory:      factory(func(map[string]bool) api.Plugin { return workflow.New() }),
		},
		{
			Name: "queue", Version: "2.1.0", APIVersion: api.PluginAPIVersion,
			Description: "Durable job queue with visibility timeout and DLQ (service \"queue\")",
			Provides:    provides("queue"), OptionalDependencies: []string{"kv"}, OptionalServices: []string{"kv"},
			ConfigSchema: schema("default_max_attempts:int"),
			Factory:      factory(func(map[string]bool) api.Plugin { return queue.New() }),
		},
		{
			Name: "scheduler", Version: "2.1.0", APIVersion: api.PluginAPIVersion,
			Description: "Persistent cron/one-shot/interval scheduler with fencing (service \"scheduler\")",
			Provides:    provides("scheduler"), OptionalDependencies: []string{"kv", "operation"}, OptionalServices: []string{"kv", "operation"},
			ConfigSchema: schema("tick_ms:int", "lease_ttl_seconds:int", "holder:string"),
			Factory:      factory(func(map[string]bool) api.Plugin { return scheduler.New() }),
		},
		{
			Name: "pubsub", Version: "2.1.0", APIVersion: api.PluginAPIVersion,
			Description: "Durable revision-ordered pub/sub + CDC log (service \"pubsub-log\")",
			Provides:    provides("pubsub-log"), OptionalDependencies: []string{"kv"}, OptionalServices: []string{"kv"},
			ConfigSchema: schema(),
			Factory:      factory(func(map[string]bool) api.Plugin { return pubsub.New() }),
		},
		{
			Name: "webhook", Version: "2.1.0", APIVersion: api.PluginAPIVersion,
			Description: "Signed webhooks in/out with SSRF guard (service \"webhook\")",
			Provides:    provides("webhook"), OptionalDependencies: []string{"kv", "operation"}, OptionalServices: []string{"kv", "operation"},
			ConfigSchema: schema("max_attempts:int", "replay_window_seconds:int", "allow_private:bool"),
			Factory:      factory(func(map[string]bool) api.Plugin { return webhook.New() }),
		},
		{
			Name: "subprocess", Version: "2.1.0", APIVersion: api.PluginAPIVersion,
			Description: "Subprocess plugin runtime, framed JSON RPC (service \"subprocess\")",
			Provides:    provides("subprocess"), OptionalDependencies: []string{"operation"}, OptionalServices: []string{"operation"},
			ConfigSchema: schema("default_timeout_seconds:int"),
			Factory:      factory(func(map[string]bool) api.Plugin { return subprocess.New() }),
		},
		{
			Name: "wasmactivity", Version: "2.1.0", APIVersion: api.PluginAPIVersion,
			Description: "Sandboxed activity runtime; real WASM refused until a runtime dep is added (service \"wasmactivity\")",
			Provides:    provides("wasmactivity"), OptionalDependencies: []string{"operation"}, OptionalServices: []string{"operation"},
			ConfigSchema: schema("default_timeout_seconds:int", "allowed_commands:list"),
			Factory:      factory(func(map[string]bool) api.Plugin { return wasmactivity.New() }),
		},
	}
}
