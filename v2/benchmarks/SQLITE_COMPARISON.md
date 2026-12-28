# SQL vs SQLite — Velocity v2.1.0

Harness: `sqlite_compare_test.go` (run: `go test -run XXX -bench BenchmarkCompare -benchtime=100x .`
in this directory). SQLite via `github.com/mattn/go-sqlite3 v1.14.52`
(bundled SQLite amalgamation; CLI oracle on the bench machine was
sqlite3 3.45.1).

## Methodology / matching

- Same schema `(id INTEGER PRIMARY KEY, name TEXT, age INT)`, same data
  (10,000 rows for select/update; insert benches start empty), same SQL.
- Prepared statements on both sides where the bench name implies it
  (Insert/SelectByPK/UpdateByPK); SelectWhere is parse-per-query both sides.
- SQLite: file DB, `journal_mode=WAL`, `synchronous=NORMAL`, one conn.
- Velocity: kernel boot path (storage-lsm + kv + sql plugins), i.e. the
  real durable stack, not an in-memory shortcut. Durability is **not**
  identical: SQLite WAL+NORMAL fsyncs the WAL on commit boundaries;
  Velocity LSM durability/fsync policy is the storage plugin's. Treat
  insert/update gaps as indicative, not a durability-matched verdict.
- Machine: shared/throttled VM (1.5 CPU). Absolute ns/op are noisy and
  **not** comparable to the M2 Pro numbers in RESULTS.md. Allocs/op are
  the stable signal. Losing rows are shown, not hidden.

## Recorded run (2026-12-28, shared VM, -benchtime=100x)

| Operation | Velocity ns/op | Velocity allocs | SQLite ns/op | SQLite allocs | Verdict |
|---|---:|---:|---:|---:|---|
| Insert (prepared-ish, autocommit) | 26,656 | 84 | 19,827 | 7 | SQLite wins |
| Select by PK (prepared) | 694,179 | 65 | 12,011 | 16 | SQLite wins big* |
| Select WHERE age>50 (5k rows out) | 113,028,939 | 284,072 | 10,202,714 | 29,268 | SQLite wins big |
| Update by PK | 160,540 | 126 | 25,622 | 5 | SQLite wins |

\* SelectByPK Velocity number is dominated by LSM point-get + VM
throttling variance (the same query via the non-prepared path measured
80,856 ns/op in the same session; SQL-layer-only over in-memory KV:
9,209 ns/op, 62 allocs — `BenchmarkEngineSelectByPK` in plugins/sql).
Re-run on dedicated hardware before quoting ratios.

## Honest reading

- Velocity SQL is **not** faster than SQLite on any row above. The
  v2.1 work prioritized correctness (NULL logic, constraints, atomicity,
  typed values) over scan-path allocations; the WHERE-scan path in
  particular allocates ~57 allocs/output row (qualified-row maps +
  result maps) vs SQLite's ~6.
- Known next levers, in order: (1) bare-row scan with scope-indexed
  column resolution instead of qualified maps; (2) result streaming
  without per-row `api.Row` maps on the ordered path; (3) LSM
  point-get cost (storage scope).
- Parallelism: statements no longer serialize on a global parse mutex
  (per-statement parser checkout, shared read lock for SELECT).
  `BenchmarkSQLSelectByPKParallel` / `BenchmarkEngineSelectByPKParallel`
  exercise it; on this 1.5-CPU VM parallel ns/op is contention-bound
  and not a speedup proof — re-run on multi-core hardware.
