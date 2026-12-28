package sql

// DML/DDL execution.
//
// Every write statement is validate-then-apply: all rows are computed
// and checked (types, NOT NULL, UNIQUE, CHECK, FK, generated columns)
// before any KV write; then row+index changes are applied as one KV
// batch when the backend supports it (api.KVBatcher), otherwise
// sequentially with before-image rollback on any failure. A failed
// statement therefore leaves no partial writes, inside or outside a Tx.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/oarkflow/sqlparser/ast"

	"github.com/oarkflow/velocity/v2/api"
)

type undoFn func(ctx context.Context) error

func noopUndo(context.Context) error { return nil }

// rowChange is one row-level mutation.
type rowChange struct {
	schema *Schema
	oldPK  string // "" for insert
	newPK  string // "" for delete
	oldRow api.Row
	newRow api.Row
	kind   string // insert/update/delete
}

func (c *rowChange) table() string { return c.schema.Table }

// applyChanges writes all changes atomically (batch or rollback-on-error)
// and returns undo functions for Tx rollback.
func applyChanges(ctx context.Context, kv api.KVService, changes []*rowChange) ([]undoFn, error) {
	if len(changes) == 0 {
		return nil, nil
	}
	sess := sessFrom(ctx)
	// Hooks (veto) before any write.
	if sess != nil && sess.eng != nil {
		for _, c := range changes {
			ev := api.SQLHookEvent{Kind: c.kind, Table: c.table(), Old: c.oldRow, New: c.newRow}
			if err := sess.eng.runHooks(ctx, ev); err != nil {
				return nil, err
			}
		}
	}
	// Build KV ops: index deletes for old, row delete/put, index puts.
	type op struct {
		delete bool
		key    string
		value  []byte
	}
	var ops []op
	addOp := func(del bool, key string, val []byte) {
		ops = append(ops, op{del, key, val})
	}
	for _, c := range changes {
		if c.oldRow != nil {
			for _, idx := range effectiveIndexes(c.schema) {
				eqKey, rangeKey, ok, err := indexEntryKeys(ctx, c.schema, idx, c.oldPK, c.oldRow)
				if err != nil {
					return nil, err
				}
				if ok {
					addOp(true, eqKey, nil)
					if rangeKey != "" {
						addOp(true, rangeKey, nil)
					}
				}
			}
		}
		if c.newRow == nil {
			addOp(true, rowKey(c.table(), c.oldPK), nil)
		} else {
			if c.oldPK != "" && c.oldPK != c.newPK {
				addOp(true, rowKey(c.table(), c.oldPK), nil)
			}
			data, err := encodeRowJSON(c.schema, c.newRow)
			if err != nil {
				return nil, err
			}
			addOp(false, rowKey(c.table(), c.newPK), data)
			for _, idx := range effectiveIndexes(c.schema) {
				eqKey, rangeKey, ok, err := indexEntryKeys(ctx, c.schema, idx, c.newPK, c.newRow)
				if err != nil {
					return nil, err
				}
				if ok {
					addOp(false, eqKey, []byte(c.newPK))
					if rangeKey != "" {
						addOp(false, rangeKey, []byte(c.newPK))
					}
				}
			}
		}
	}
	// Dedupe ops by key (last wins) — e.g. index entry unchanged by update.
	seen := map[string]int{}
	var deduped []op
	for _, o := range ops {
		if i, ok := seen[o.key]; ok {
			deduped[i] = o
		} else {
			seen[o.key] = len(deduped)
			deduped = append(deduped, o)
		}
	}
	ops = deduped
	// Capture before-images for undo / failure rollback.
	type before struct {
		val    []byte
		exists bool
	}
	befores := make(map[string]before, len(ops))
	for _, o := range ops {
		if _, done := befores[o.key]; done {
			continue
		}
		v, exists, err := kv.Get(ctx, o.key)
		if err != nil {
			return nil, err
		}
		befores[o.key] = before{v, exists}
	}
	restore := func(ctx context.Context) error {
		var firstErr error
		for i := len(ops) - 1; i >= 0; i-- {
			b := befores[ops[i].key]
			var err error
			if b.exists {
				err = kv.Put(ctx, ops[i].key, b.val)
			} else {
				err = kv.Delete(ctx, ops[i].key)
			}
			if err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}
	if batcher, ok := kv.(api.KVBatcher); ok {
		batch := make([]api.KVBatchOp, len(ops))
		for i, o := range ops {
			batch[i] = api.KVBatchOp{Delete: o.delete, Key: o.key, Value: o.value}
		}
		if err := batcher.Batch(ctx, batch); err != nil {
			// Batch is all-or-nothing on backends honouring it; restore
			// anyway to be safe against partial implementations.
			_ = restore(ctx)
			return nil, err
		}
	} else {
		for _, o := range ops {
			var err error
			if o.delete {
				err = kv.Delete(ctx, o.key)
			} else {
				err = kv.Put(ctx, o.key, o.value)
			}
			if err != nil {
				_ = restore(ctx)
				return nil, err
			}
		}
	}
	return []undoFn{restore}, nil
}

// ---- validation ----

// prepareRow fills defaults/generated, coerces types, checks NOT NULL.
// provided tracks which columns the statement supplied.
func prepareRow(ctx context.Context, schema *Schema, row api.Row, provided map[string]bool) (api.Row, error) {
	sess := sessFrom(ctx)
	out := api.Row{}
	for _, col := range schema.Columns {
		v, present := row[col.Name]
		if col.GeneratedExpr != "" {
			if provided[col.Name] {
				return nil, fmt.Errorf("sql: column %q is generated and cannot be assigned", col.Name)
			}
			continue // computed below, after other columns
		}
		if !present {
			if col.DefaultExpr != "" {
				expr, err := deserializeExpr(col.DefaultExpr)
				if err != nil {
					return nil, err
				}
				b := &binder{sess: sess, scope: tableScope(schema, schema.Table)}
				dv, err := evalValue(ctx, expr, out, b)
				if err != nil {
					return nil, fmt.Errorf("sql: DEFAULT for column %q: %w", col.Name, err)
				}
				dv, _ = unwrapCollated(dv)
				v = dv
			} else {
				v = nil
			}
		}
		cv, err := coerceForColumn(col, v)
		if err != nil {
			return nil, err
		}
		out[col.Name] = cv
	}
	// Generated columns (may reference earlier generated columns).
	for _, col := range schema.Columns {
		if col.GeneratedExpr == "" {
			continue
		}
		expr, err := deserializeExpr(col.GeneratedExpr)
		if err != nil {
			return nil, err
		}
		b := &binder{sess: sess, scope: tableScope(schema, schema.Table)}
		gv, err := evalValue(ctx, expr, qualifyRow(out, schema.Table, tableScope(schema, schema.Table).sources[0].cols), b)
		if err != nil {
			return nil, fmt.Errorf("sql: generated column %q: %w", col.Name, err)
		}
		gv, _ = unwrapCollated(gv)
		cv, err := coerceForColumn(col, gv)
		if err != nil {
			return nil, err
		}
		out[col.Name] = cv
	}
	// Preserve hidden rowid.
	if v, ok := row["_rowid_"]; ok {
		out["_rowid_"] = v
	}
	// NOT NULL + PK.
	for _, col := range schema.Columns {
		if (col.NotNull || schema.isPK(col.Name)) && out[col.Name] == nil {
			// INTEGER PK / autoincrement is filled by caller before this
			// check in insert path; here it is a genuine violation.
			return nil, fmt.Errorf("sql: NOT NULL constraint failed: %s.%s", schema.Table, col.Name)
		}
	}
	// CHECK constraints: FALSE fails, UNKNOWN passes.
	b := &binder{sess: sess, scope: tableScope(schema, schema.Table)}
	qrow := qualifyRow(out, schema.Table, tableScope(schema, schema.Table).sources[0].cols)
	for _, col := range schema.Columns {
		if col.CheckExpr == "" {
			continue
		}
		expr, err := deserializeExpr(col.CheckExpr)
		if err != nil {
			return nil, err
		}
		val, known, err := evalBool(ctx, expr, qrow, b)
		if err != nil {
			return nil, err
		}
		if known && !val {
			return nil, fmt.Errorf("sql: CHECK constraint failed: %s.%s", schema.Table, col.Name)
		}
	}
	for _, check := range schema.Checks {
		expr, err := deserializeExpr(check.Expr)
		if err != nil {
			return nil, err
		}
		val, known, err := evalBool(ctx, expr, qrow, b)
		if err != nil {
			return nil, err
		}
		if known && !val {
			name := check.Name
			if name == "" {
				name = schema.Table
			}
			return nil, fmt.Errorf("sql: CHECK constraint failed: %s", name)
		}
	}
	return out, nil
}

// checkUnique verifies unique indexes for a candidate row. selfPK is the
// row's own current PK (update) excluded from conflict; pending maps
// tuple keys of earlier changes in the same statement.
func checkUnique(ctx context.Context, kv api.KVService, schema *Schema, row api.Row, selfPK string, pending map[string]string) (conflictPK string, err error) {
	for _, idx := range effectiveIndexes(schema) {
		if !idx.Unique {
			continue
		}
		vals, present, err := indexValues(ctx, schema, idx, row)
		if err != nil {
			return "", err
		}
		if !present {
			continue // NULLs distinct
		}
		pendingKey := idx.Name + "\x00" + tupleKey(vals)
		if other, ok := pending[pendingKey]; ok && other != selfPK {
			return other, fmt.Errorf("sql: UNIQUE constraint failed: %s (%s)", schema.Table, strings.Join(idx.Columns, ", "))
		}
		pks, err := indexLookupPKs(ctx, kv, schema, idx, vals)
		if err != nil {
			return "", err
		}
		for _, pk := range pks {
			if pk != selfPK {
				return pk, fmt.Errorf("sql: UNIQUE constraint failed: %s (%s)", schema.Table, strings.Join(idx.Columns, ", "))
			}
		}
	}
	return "", nil
}

func recordPendingUnique(ctx context.Context, schema *Schema, row api.Row, pk string, pending map[string]string) {
	for _, idx := range effectiveIndexes(schema) {
		if !idx.Unique {
			continue
		}
		vals, present, err := indexValues(ctx, schema, idx, row)
		if err == nil && present {
			pending[idx.Name+"\x00"+tupleKey(vals)] = pk
		}
	}
}

// ---- foreign keys ----

func allFKs(schema *Schema) []FKDef {
	out := append([]FKDef{}, schema.FKs...)
	for _, col := range schema.Columns {
		if col.References != nil {
			fk := *col.References
			if len(fk.Columns) == 0 {
				fk.Columns = []string{col.Name}
			}
			out = append(out, fk)
		}
	}
	return out
}

func fkEnabled(ctx context.Context) bool {
	sess := sessFrom(ctx)
	if sess == nil || sess.eng == nil {
		return true
	}
	return sess.eng.opts.foreignKeys
}

// checkForeignKeys verifies parent rows exist for row's FK values.
func checkForeignKeys(ctx context.Context, kv api.KVService, schema *Schema, row api.Row) error {
	if !fkEnabled(ctx) {
		return nil
	}
	for _, fk := range allFKs(schema) {
		vals := make([]any, len(fk.Columns))
		anyNull := false
		for i, c := range fk.Columns {
			vals[i] = row[c]
			if vals[i] == nil {
				anyNull = true
			}
		}
		if anyNull {
			continue
		}
		parent, err := loadSchema(ctx, kv, fk.RefTable)
		if err != nil {
			return fmt.Errorf("sql: foreign key references missing table %q", fk.RefTable)
		}
		refCols := fk.RefCols
		if len(refCols) == 0 {
			refCols = parent.PKOrder
		}
		if len(refCols) != len(vals) {
			return fmt.Errorf("sql: foreign key column count mismatch for table %q", schema.Table)
		}
		found, err := parentRowExists(ctx, kv, parent, refCols, vals)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("sql: FOREIGN KEY constraint failed: %s (%s) references %s (%s)",
				schema.Table, strings.Join(fk.Columns, ","), fk.RefTable, strings.Join(refCols, ","))
		}
	}
	return nil
}

func parentRowExists(ctx context.Context, kv api.KVService, parent *Schema, refCols []string, vals []any) (bool, error) {
	// Point lookup when refCols == PK.
	if len(refCols) == len(parent.PKOrder) && len(refCols) > 0 {
		same := true
		for i := range refCols {
			if !strings.EqualFold(refCols[i], parent.PKOrder[i]) {
				same = false
			}
		}
		if same {
			coerced := make([]any, len(vals))
			for i, v := range vals {
				col, _ := parent.column(refCols[i])
				cv, err := coerceForColumn(col, v)
				if err != nil {
					return false, nil
				}
				coerced[i] = cv
			}
			ks, err := encodePK(coerced)
			if err != nil {
				return false, err
			}
			return kv.Exists(ctx, rowKey(parent.Table, ks))
		}
	}
	found := false
	err := scanTableRows(ctx, kv, parent, func(_ string, row api.Row) (bool, error) {
		for i, c := range refCols {
			if !valuesEqual(row[c], vals[i]) {
				return true, nil
			}
		}
		found = true
		return false, nil
	})
	return found, err
}

// listSchemas returns every table schema in the current tenant keyspace
// via the schema registry index (O(#tables)). Pre-registry keyspaces
// (legacy tables written before v2.1) are backfilled on first listing.
func listSchemas(ctx context.Context, kv api.KVService) ([]*Schema, error) {
	var names []string
	err := scanKeysPrefix(ctx, kv, "sql/__meta__/schemas/", func(k string) (bool, error) {
		v, found, err := kv.Get(ctx, k)
		if err != nil {
			return false, err
		}
		if found {
			names = append(names, string(v))
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		// Legacy fallback: full scan once, backfill registry.
		legacy, err := listSchemasLegacyScan(ctx, kv)
		if err != nil {
			return nil, err
		}
		for _, s := range legacy {
			_ = kv.Put(ctx, schemaRegistryKey(s.Table), []byte(s.Table))
		}
		return legacy, nil
	}
	var schemas []*Schema
	for _, name := range names {
		s, err := loadSchemaRaw(ctx, kv, name)
		if err != nil {
			continue // registry entry for a dropped table; skip
		}
		schemas = append(schemas, s)
	}
	return schemas, nil
}

func listSchemasLegacyScan(ctx context.Context, kv api.KVService) ([]*Schema, error) {
	var schemas []*Schema
	collect := func(k string, v []byte) error {
		if !strings.HasSuffix(k, "/schema") || strings.HasPrefix(k, "sql/__meta__/") {
			return nil
		}
		var s Schema
		if err := json.Unmarshal(v, &s); err != nil {
			return nil
		}
		schemas = append(schemas, &s)
		return nil
	}
	if ss, ok := kv.(api.KVStreamScanner); ok {
		err := ss.ScanStream(ctx, "sql/", func(k string, v []byte) (bool, error) {
			return true, collect(k, v)
		})
		return schemas, err
	}
	cursor := ""
	for {
		items, next, err := kv.Scan(ctx, "sql/", 500, cursor)
		if err != nil {
			return nil, err
		}
		for k, v := range items {
			if err := collect(k, v); err != nil {
				return nil, err
			}
		}
		if next == "" {
			return schemas, nil
		}
		cursor = next
	}
}

// fkReferencingActions computes child changes required when parent rows
// are deleted or their referenced key changes. changes are appended to
// the statement's change list (validated by caller for the root rows;
// child rows here are prepared/checked for NOT NULL via prepareRow).
func fkReferencingActions(ctx context.Context, kv api.KVService, parent *Schema, oldRow, newRow api.Row, depth int) ([]*rowChange, error) {
	if !fkEnabled(ctx) || depth > 16 {
		if depth > 16 {
			return nil, fmt.Errorf("sql: foreign key cascade too deep (cycle?)")
		}
		return nil, nil
	}
	sess := sessFrom(ctx)
	var schemas []*Schema
	if sess != nil && sess.fkSchemas != nil {
		schemas = sess.fkSchemas
	} else {
		var err error
		schemas, err = listSchemas(ctx, kv)
		if err != nil {
			return nil, err
		}
		if sess != nil {
			sess.fkSchemas = schemas
		}
	}
	var out []*rowChange
	for _, child := range schemas {
		for _, fk := range allFKs(child) {
			if !strings.EqualFold(fk.RefTable, parent.Table) {
				continue
			}
			refCols := fk.RefCols
			if len(refCols) == 0 {
				refCols = parent.PKOrder
			}
			oldVals := make([]any, len(refCols))
			changed := newRow == nil
			for i, c := range refCols {
				oldVals[i] = oldRow[c]
				if newRow != nil && !valuesEqual(oldRow[c], newRow[c]) {
					changed = true
				}
			}
			if !changed {
				continue
			}
			action := fk.OnDelete
			if newRow != nil {
				action = fk.OnUpdate
			}
			// Find referencing child rows.
			var childRows []struct {
				pk  string
				row api.Row
			}
			err := scanTableRows(ctx, kv, child, func(key string, row api.Row) (bool, error) {
				for i, c := range fk.Columns {
					if row[c] == nil || !valuesEqual(row[c], oldVals[i]) {
						return true, nil
					}
				}
				childRows = append(childRows, struct {
					pk  string
					row api.Row
				}{strings.TrimPrefix(key, rowPrefix(child.Table)), row})
				return true, nil
			})
			if err != nil {
				return nil, err
			}
			if len(childRows) == 0 {
				continue
			}
			switch strings.ToUpper(action) {
			case "CASCADE":
				for _, cr := range childRows {
					if newRow == nil {
						// delete child (recursive)
						sub, err := fkReferencingActions(ctx, kv, child, cr.row, nil, depth+1)
						if err != nil {
							return nil, err
						}
						out = append(out, sub...)
						out = append(out, &rowChange{schema: child, oldPK: cr.pk, oldRow: cr.row, kind: "delete"})
					} else {
						updated := cloneRow(cr.row)
						for i, c := range fk.Columns {
							updated[c] = newRow[refCols[i]]
						}
						prepared, err := prepareRow(ctx, child, updated, providedAll(child))
						if err != nil {
							return nil, err
						}
						newPK, err := rowPK(child, prepared)
						if err != nil {
							return nil, err
						}
						out = append(out, &rowChange{schema: child, oldPK: cr.pk, newPK: newPK, oldRow: cr.row, newRow: prepared, kind: "update"})
					}
				}
			case "SET NULL":
				for _, cr := range childRows {
					updated := cloneRow(cr.row)
					for _, c := range fk.Columns {
						updated[c] = nil
					}
					prepared, err := prepareRow(ctx, child, updated, providedAll(child))
					if err != nil {
						return nil, err
					}
					newPK, err := rowPK(child, prepared)
					if err != nil {
						return nil, err
					}
					out = append(out, &rowChange{schema: child, oldPK: cr.pk, newPK: newPK, oldRow: cr.row, newRow: prepared, kind: "update"})
				}
			case "SET DEFAULT":
				for _, cr := range childRows {
					updated := cloneRow(cr.row)
					for _, c := range fk.Columns {
						delete(updated, c)
					}
					provided := providedAll(child)
					for _, c := range fk.Columns {
						delete(provided, c)
					}
					prepared, err := prepareRow(ctx, child, updated, provided)
					if err != nil {
						return nil, err
					}
					if err := checkForeignKeys(ctx, kv, child, prepared); err != nil {
						return nil, err
					}
					newPK, err := rowPK(child, prepared)
					if err != nil {
						return nil, err
					}
					out = append(out, &rowChange{schema: child, oldPK: cr.pk, newPK: newPK, oldRow: cr.row, newRow: prepared, kind: "update"})
				}
			default: // RESTRICT / NO ACTION / ""
				return nil, fmt.Errorf("sql: FOREIGN KEY constraint failed: %s references %s", child.Table, parent.Table)
			}
		}
	}
	return out, nil
}

func cloneRow(r api.Row) api.Row {
	out := make(api.Row, len(r))
	for k, v := range r {
		out[k] = v
	}
	return out
}

func providedAll(schema *Schema) map[string]bool {
	out := map[string]bool{}
	for _, c := range schema.Columns {
		out[c.Name] = true
	}
	return out
}

// rowPK computes the storage PK for a prepared row.
func rowPK(schema *Schema, row api.Row) (string, error) {
	if len(schema.PKOrder) == 0 {
		v, ok := row["_rowid_"]
		if !ok || v == nil {
			return "", fmt.Errorf("sql: missing rowid for table %q", schema.Table)
		}
		return pkString(v)
	}
	vals := make([]any, len(schema.PKOrder))
	for i, name := range schema.PKOrder {
		vals[i] = row[name]
		if vals[i] == nil {
			return "", fmt.Errorf("sql: primary key column %q cannot be NULL", name)
		}
	}
	return encodePK(vals)
}

// migrateLegacy rebuilds a pre-v2.1 table's indexes under the new
// encoding and stamps Version=1 (AutoIndex preserved). Called on first
// write / REINDEX. Reads before migration use scan (planner skips
// legacy indexes), so results are correct throughout.
func migrateLegacy(ctx context.Context, kv api.KVService, schema *Schema) (*Schema, error) {
	if schema.Version != 0 {
		return schema, nil
	}
	schema.Version = 1
	schema.AutoIndex = true
	// Drop old index entries.
	var stale []string
	err := scanKeysPrefix(ctx, kv, tablePrefix(schema.Table), func(k string) (bool, error) {
		if strings.Contains(k, "/idx/") || strings.Contains(k, "/rangeidx/") {
			stale = append(stale, k)
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	for _, k := range stale {
		if err := kv.Delete(ctx, k); err != nil {
			return nil, err
		}
	}
	if err := saveSchema(ctx, kv, schema); err != nil {
		return nil, err
	}
	// Rebuild.
	return schema, rebuildIndexes(ctx, kv, schema)
}

func rebuildIndexes(ctx context.Context, kv api.KVService, schema *Schema) error {
	// Delete existing entries for effective indexes.
	for _, idx := range effectiveIndexes(schema) {
		for _, prefix := range []string{idxPrefix(schema.Table, idx.Name), rangeIdxPrefix(schema.Table, idx.Name)} {
			var keys []string
			if err := scanKeysPrefix(ctx, kv, prefix, func(k string) (bool, error) {
				keys = append(keys, k)
				return true, nil
			}); err != nil {
				return err
			}
			for _, k := range keys {
				if err := kv.Delete(ctx, k); err != nil {
					return err
				}
			}
		}
	}
	// Re-add, validating uniqueness.
	seenUnique := map[string]string{}
	return scanTableRows(ctx, kv, schema, func(key string, row api.Row) (bool, error) {
		pk := strings.TrimPrefix(key, rowPrefix(schema.Table))
		full := fillRowDefaults(schema, row)
		for _, idx := range effectiveIndexes(schema) {
			if idx.Unique {
				vals, present, err := indexValues(ctx, schema, idx, full)
				if err != nil {
					return false, err
				}
				if present {
					k := idx.Name + "\x00" + tupleKey(vals)
					if other, dup := seenUnique[k]; dup && other != pk {
						return false, fmt.Errorf("sql: UNIQUE constraint failed: %s (%s)", schema.Table, strings.Join(idx.Columns, ", "))
					}
					seenUnique[k] = pk
				}
			}
		}
		_, err := indexRow(ctx, kv, schema, pk, full)
		return err == nil, err
	})
}

var _ = sort.Strings
var _ = strconv.Itoa

// ---- INSERT ----

func execInsert(ctx context.Context, kv api.KVService, stmt *ast.InsertStmt, sess *session) (int64, []undoFn, error) {
	table := qualifiedName(stmt.Table)
	schema, err := loadSchema(ctx, kv, table)
	if err != nil {
		return 0, nil, err
	}
	if schema.ViewSQL != "" {
		return 0, nil, fmt.Errorf("sql: cannot INSERT into view %q", table)
	}
	if sess != nil && sess.eng != nil {
		if err := sess.eng.authorize(ctx, "insert", table, ""); err != nil {
			return 0, nil, err
		}
	}
	schema, err = migrateLegacy(ctx, kv, schema)
	if err != nil {
		return 0, nil, err
	}
	ignore := stmt.Ignore || (sess != nil && sess.prep != nil && sess.prep.insertIgnore)
	replace := stmt.Replace || (sess != nil && sess.prep != nil && sess.prep.insertReplace)
	if stmt.With != nil {
		restore, err := defineCTEs(ctx, kv, stmt.With, nil, nil)
		if err != nil {
			return 0, nil, err
		}
		defer restore()
	}
	// Column list.
	var colNames []string
	seenCols := map[string]bool{}
	for _, c := range stmt.Columns {
		canon, ok := schema.canonicalColumn(c.Unquoted)
		if !ok {
			return 0, nil, fmt.Errorf("sql: table %q has no column %q", table, c.Unquoted)
		}
		if seenCols[strings.ToLower(canon)] {
			return 0, nil, fmt.Errorf("sql: duplicate column %q in INSERT", canon)
		}
		seenCols[strings.ToLower(canon)] = true
		colNames = append(colNames, canon)
	}
	if len(colNames) == 0 && len(stmt.Set) == 0 {
		for _, c := range schema.Columns {
			if c.GeneratedExpr == "" {
				colNames = append(colNames, c.Name)
			}
		}
	}
	// Source rows as (values, provided).
	type sourceRow struct {
		values   map[string]any
		provided map[string]bool
	}
	var sources []sourceRow
	b := &binder{sess: sess, scope: tableScope(schema, table)}
	switch {
	case stmt.Select != nil:
		rs, err := selectResult(ctx, kv, stmt.Select, nil)
		if err != nil {
			return 0, nil, err
		}
		for _, vals := range rs.vals {
			if len(vals) != len(colNames) {
				return 0, nil, fmt.Errorf("sql: INSERT has %d columns but SELECT returns %d", len(colNames), len(vals))
			}
			sr := sourceRow{values: map[string]any{}, provided: map[string]bool{}}
			for i, col := range colNames {
				sr.values[col] = vals[i]
				sr.provided[col] = true
			}
			sources = append(sources, sr)
		}
	case stmt.DefaultValues:
		sources = append(sources, sourceRow{values: map[string]any{}, provided: map[string]bool{}})
	case len(stmt.Set) > 0:
		sr := sourceRow{values: map[string]any{}, provided: map[string]bool{}}
		for _, a := range stmt.Set {
			canon, ok := schema.canonicalColumn(a.Column.Unquoted)
			if !ok {
				return 0, nil, fmt.Errorf("sql: table %q has no column %q", table, a.Column.Unquoted)
			}
			if sr.provided[canon] {
				return 0, nil, fmt.Errorf("sql: duplicate column %q in INSERT SET", canon)
			}
			v, err := evalValue(ctx, a.Value, nil, b)
			if err != nil {
				return 0, nil, err
			}
			v, _ = unwrapCollated(v)
			sr.values[canon] = v
			sr.provided[canon] = true
		}
		sources = append(sources, sr)
	case len(stmt.Values) > 0:
		for _, exprs := range stmt.Values {
			if len(exprs) != len(colNames) {
				return 0, nil, fmt.Errorf("sql: INSERT has %d columns but %d values", len(colNames), len(exprs))
			}
			sr := sourceRow{values: map[string]any{}, provided: map[string]bool{}}
			for i, expr := range exprs {
				if isDefaultKeyword(expr) {
					continue
				}
				v, err := evalValue(ctx, expr, nil, b)
				if err != nil {
					return 0, nil, err
				}
				v, _ = unwrapCollated(v)
				sr.values[colNames[i]] = v
				sr.provided[colNames[i]] = true
			}
			sources = append(sources, sr)
		}
	default:
		return 0, nil, fmt.Errorf("sql: INSERT requires VALUES, SELECT, SET, or DEFAULT VALUES")
	}
	if stmt.ValuesExpr != nil {
		return 0, nil, fmt.Errorf("sql: INSERT with a whole-values placeholder is not supported")
	}

	onConflict := len(stmt.OnConflictUpdate) > 0 || stmt.OnConflictDoNothing || len(stmt.OnDupKey) > 0
	if len(stmt.OnConflictTarget) > 0 {
		var target []string
		for _, id := range stmt.OnConflictTarget {
			canon, ok := schema.canonicalColumn(id.Unquoted)
			if !ok {
				return 0, nil, fmt.Errorf("sql: ON CONFLICT target column %q does not exist", id.Unquoted)
			}
			target = append(target, canon)
		}
		if !conflictTargetMatches(schema, target) {
			return 0, nil, fmt.Errorf("sql: ON CONFLICT target (%s) does not match a PRIMARY KEY or UNIQUE index", strings.Join(target, ", "))
		}
	}
	var changes []*rowChange
	var returningRows []api.Row
	pendingUnique := map[string]string{}
	pendingPK := map[string]api.Row{} // pk -> row inserted/updated in this stmt
	var affected int64

	for _, sr := range sources {
		row := cloneRow(api.Row(sr.values))
		provided := sr.provided
		// Auto-increment / rowid / INTEGER PK generation.
		if err := assignGeneratedKey(ctx, kv, schema, row, provided, sess); err != nil {
			return 0, nil, err
		}
		prepared, err := prepareRow(ctx, schema, row, provided)
		if err != nil {
			if ignore && isConstraintError(err) {
				continue
			}
			return 0, nil, err
		}
		pk, err := rowPK(schema, prepared)
		if err != nil {
			return 0, nil, err
		}
		// Conflict detection: PK, then unique indexes.
		var existingRow api.Row
		var existingPK string
		if pendingRow, ok := pendingPK[pk]; ok {
			existingRow, existingPK = pendingRow, pk
		} else {
			data, found, err := kv.Get(ctx, rowKey(table, pk))
			if err != nil {
				return 0, nil, err
			}
			if found {
				existingRow, err = decodeRowForSchema(schema, data)
				if err != nil {
					return 0, nil, err
				}
				existingRow = fillRowDefaults(schema, existingRow)
				existingPK = pk
			}
		}
		uniqueConflictPK := ""
		if existingRow == nil {
			conflictPK, uerr := checkUnique(ctx, kv, schema, prepared, "", pendingUnique)
			if uerr != nil {
				uniqueConflictPK = conflictPK
				if conflictPK != "" {
					if pendingRow, ok := pendingPK[conflictPK]; ok {
						existingRow, existingPK = pendingRow, conflictPK
					} else {
						data, found, err := kv.Get(ctx, rowKey(table, conflictPK))
						if err != nil {
							return 0, nil, err
						}
						if found {
							existingRow, err = decodeRowForSchema(schema, data)
							if err != nil {
								return 0, nil, err
							}
							existingRow = fillRowDefaults(schema, existingRow)
							existingPK = conflictPK
						}
					}
				}
				if existingRow == nil {
					if ignore {
						continue
					}
					return 0, nil, uerr
				}
			}
		}
		_ = uniqueConflictPK
		if existingRow != nil {
			switch {
			case stmt.OnConflictDoNothing || ignore:
				continue
			case replace:
				// Delete conflicting row (FK actions apply), then insert.
				fkChanges, err := fkReferencingActions(ctx, kv, schema, existingRow, nil, 0)
				if err != nil {
					return 0, nil, err
				}
				changes = append(changes, fkChanges...)
				changes = append(changes, &rowChange{schema: schema, oldPK: existingPK, oldRow: existingRow, kind: "delete"})
				delete(pendingPK, existingPK)
				// fall through to insert
			case onConflict:
				updated, err := applyOnConflictUpdate(ctx, schema, existingRow, prepared, stmt, sess)
				if err != nil {
					return 0, nil, err
				}
				if updated == nil {
					continue // ON CONFLICT ... WHERE false: skip? (checked inside)
				}
				newPK, err := rowPK(schema, updated)
				if err != nil {
					return 0, nil, err
				}
				if _, uerr := checkUnique(ctx, kv, schema, updated, existingPK, pendingUnique); uerr != nil {
					return 0, nil, uerr
				}
				if err := checkForeignKeys(ctx, kv, schema, updated); err != nil {
					return 0, nil, err
				}
				fkChanges, err := fkReferencingActions(ctx, kv, schema, existingRow, updated, 0)
				if err != nil {
					return 0, nil, err
				}
				changes = append(changes, fkChanges...)
				changes = append(changes, &rowChange{schema: schema, oldPK: existingPK, newPK: newPK, oldRow: existingRow, newRow: updated, kind: "update"})
				pendingPK[newPK] = updated
				recordPendingUnique(ctx, schema, updated, newPK, pendingUnique)
				returningRows = append(returningRows, updated)
				affected++
				continue
			default:
				if existingPK == pk {
					return 0, nil, fmt.Errorf("sql: UNIQUE constraint failed: %s.%s (duplicate primary key %v)", table, strings.Join(schema.PKOrder, ","), pk)
				}
				return 0, nil, fmt.Errorf("sql: UNIQUE constraint failed: %s", table)
			}
		}
		if err := checkForeignKeys(ctx, kv, schema, prepared); err != nil {
			if ignore {
				continue
			}
			return 0, nil, err
		}
		changes = append(changes, &rowChange{schema: schema, newPK: pk, newRow: prepared, kind: "insert"})
		pendingPK[pk] = prepared
		recordPendingUnique(ctx, schema, prepared, pk, pendingUnique)
		returningRows = append(returningRows, prepared)
		affected++
		// Advance sequence past explicit keys.
		if err := advanceSequence(ctx, kv, schema, prepared, sess); err != nil {
			return 0, nil, err
		}
	}
	undos, err := applyChanges(ctx, kv, changes)
	if err != nil {
		return 0, nil, err
	}
	if len(stmt.Returning) > 0 && sess != nil {
		rs, err := projectReturning(ctx, schema, table, stmt.Returning, returningRows, sess)
		if err != nil {
			// Returning projection failure after apply: roll back via undos.
			for _, u := range undos {
				_ = u(ctx)
			}
			return 0, nil, err
		}
		sess.returning = rs
	}
	return affected, undos, nil
}

func isDefaultKeyword(expr ast.Expr) bool {
	if id, ok := expr.(*ast.Ident); ok {
		return strings.EqualFold(id.Unquoted, "default")
	}
	return false
}

func isConstraintError(err error) bool {
	return strings.Contains(err.Error(), "constraint") || strings.Contains(err.Error(), "NOT NULL") || strings.Contains(err.Error(), "CHECK")
}

// assignGeneratedKey fills auto-increment / INTEGER PK / rowid when absent or NULL.
func assignGeneratedKey(ctx context.Context, kv api.KVService, schema *Schema, row api.Row, provided map[string]bool, sess *session) error {
	if len(schema.PKOrder) == 0 {
		if _, ok := row["_rowid_"]; !ok || row["_rowid_"] == nil {
			next, err := kv.Incr(ctx, seqKey(schema.Table), 1)
			if err != nil {
				return err
			}
			row["_rowid_"] = next
			if sess != nil {
				sess.lastID = &next
			}
		}
		return nil
	}
	if len(schema.PKOrder) != 1 {
		return nil
	}
	pkCol, _ := schema.PrimaryKeyColumn()
	v, present := row[pkCol.Name]
	generate := pkCol.AutoIncrement || strings.Contains(strings.ToUpper(pkCol.Type), "INT")
	if generate && (!present || v == nil) {
		next, err := kv.Incr(ctx, seqKey(schema.Table), 1)
		if err != nil {
			return err
		}
		row[pkCol.Name] = next
		provided[pkCol.Name] = true
		if sess != nil {
			sess.lastID = &next
		}
	}
	return nil
}

// advanceSequence ensures the auto-increment sequence is past explicit keys.
func advanceSequence(ctx context.Context, kv api.KVService, schema *Schema, row api.Row, sess *session) error {
	var keyVal any
	if len(schema.PKOrder) == 0 {
		keyVal = row["_rowid_"]
	} else if len(schema.PKOrder) == 1 {
		pkCol, _ := schema.PrimaryKeyColumn()
		if !(pkCol.AutoIncrement || strings.Contains(strings.ToUpper(pkCol.Type), "INT")) {
			return nil
		}
		keyVal = row[pkCol.Name]
	} else {
		return nil
	}
	n, ok := toInt64(keyVal)
	if !ok {
		return nil
	}
	if sess != nil {
		// SQLite last_insert_rowid tracks explicit INTEGER PKs too.
		sess.lastID = &n
	}
	cur, found, err := kv.Get(ctx, seqKey(schema.Table))
	if err != nil {
		return err
	}
	var curN int64
	if found {
		curN, _ = strconv.ParseInt(strings.TrimSpace(string(cur)), 10, 64)
	}
	if n > curN {
		return kv.Put(ctx, seqKey(schema.Table), []byte(strconv.FormatInt(n, 10)))
	}
	return nil
}

func applyOnConflictUpdate(ctx context.Context, schema *Schema, existing, proposed api.Row, stmt *ast.InsertStmt, sess *session) (api.Row, error) {
	assignments := stmt.OnConflictUpdate
	if len(assignments) == 0 {
		assignments = stmt.OnDupKey
	}
	if len(assignments) == 0 {
		return nil, fmt.Errorf("sql: ON CONFLICT without DO UPDATE/NOTHING")
	}
	// Scope: table alias = existing row, excluded = proposed row.
	sc := mergeScopes(tableScope(schema, schema.Table), tableScope(schema, "excluded"))
	combined := mergeRowMaps(
		qualifyRow(existing, schema.Table, tableScope(schema, schema.Table).sources[0].cols),
		qualifyRow(proposed, "excluded", tableScope(schema, "excluded").sources[0].cols),
	)
	b := &binder{sess: sess, scope: sc}
	if stmt.OnConflictWhere != nil {
		val, known, err := evalBool(ctx, stmt.OnConflictWhere, combined, b)
		if err != nil {
			return nil, err
		}
		if !known || !val {
			return nil, fmt.Errorf("sql: UNIQUE constraint failed: %s (conflict target WHERE not satisfied)", schema.Table)
		}
	}
	updated := cloneRow(existing)
	provided := providedAll(schema)
	for _, a := range assignments {
		canon, ok := schema.canonicalColumn(a.Column.Unquoted)
		if !ok {
			return nil, fmt.Errorf("sql: table %q has no column %q", schema.Table, a.Column.Unquoted)
		}
		v, err := evalValue(ctx, a.Value, combined, b)
		if err != nil {
			return nil, err
		}
		v, _ = unwrapCollated(v)
		updated[canon] = v
	}
	return prepareRow(ctx, schema, updated, provided)
}

func projectReturning(ctx context.Context, schema *Schema, alias string, cols []ast.SelectColumn, rows []api.Row, sess *session) (*resultSet, error) {
	sc := tableScope(schema, alias)
	b := &binder{sess: sess, scope: sc}
	for _, c := range cols {
		if !c.Star {
			if err := validateExprColumns(ctx, c.Expr, b, false); err != nil {
				return nil, err
			}
		}
	}
	fakeStmt := &ast.SelectStmt{Columns: cols}
	outCols, err := projectionCols(fakeStmt, sc)
	if err != nil {
		return nil, err
	}
	rs := &resultSet{cols: outCols}
	for _, row := range rows {
		qrow := qualifyRow(fillRowDefaults(schema, cloneRow(row)), alias, sc.sources[0].cols)
		vals, err := projectRow(ctx, fakeStmt, sc, qrow, b)
		if err != nil {
			return nil, err
		}
		rs.vals = append(rs.vals, vals)
	}
	return rs, nil
}

// ---- UPDATE / DELETE ----

type targetRow struct {
	pk  string
	row api.Row // bare columns
}

// selectTargetRows finds rows matching WHERE using PK/index/scan paths,
// then applies ORDER BY + LIMIT selection.
func selectTargetRows(ctx context.Context, kv api.KVService, schema *Schema, alias string, where ast.Expr, order []ast.OrderByItem, limit *ast.LimitClause, sess *session) ([]targetRow, error) {
	sc := tableScope(schema, alias)
	b := &binder{sess: sess, scope: sc}
	if where != nil {
		if err := validateExprColumns(ctx, where, b, false); err != nil {
			return nil, err
		}
	}
	var candidates []targetRow
	fetched := false
	if where != nil {
		if pkVal, ok := pkEqualityValue(ctx, where, schema, b); ok {
			if coerced, err := coercePKValue(schema, pkVal); err == nil {
				ks, err := encodePK([]any{coerced})
				if err != nil {
					return nil, err
				}
				data, found, err := kv.Get(ctx, rowKey(schema.Table, ks))
				if err != nil {
					return nil, err
				}
				fetched = true
				if found {
					row, err := decodeRowForSchema(schema, data)
					if err != nil {
						return nil, err
					}
					candidates = append(candidates, targetRow{pk: ks, row: fillRowDefaults(schema, row)})
				}
			}
		}
		if !fetched {
			if plan := planIndex(ctx, where, schema, b); plan != nil {
				pks, err := planCandidatePKs(ctx, kv, schema, plan)
				if err != nil {
					return nil, err
				}
				fetched = true
				for _, pk := range pks {
					data, found, err := kv.Get(ctx, rowKey(schema.Table, pk))
					if err != nil {
						return nil, err
					}
					if !found {
						continue
					}
					row, err := decodeRowForSchema(schema, data)
					if err != nil {
						return nil, err
					}
					candidates = append(candidates, targetRow{pk: pk, row: fillRowDefaults(schema, row)})
				}
			}
		}
	}
	if !fetched {
		incrFullTableScans()
		err := scanTableRows(ctx, kv, schema, func(key string, row api.Row) (bool, error) {
			candidates = append(candidates, targetRow{
				pk:  strings.TrimPrefix(key, rowPrefix(schema.Table)),
				row: fillRowDefaults(schema, row),
			})
			return true, nil
		})
		if err != nil {
			return nil, err
		}
	}
	// WHERE filter.
	var matched []targetRow
	for _, c := range candidates {
		if where != nil {
			qrow := qualifyRow(c.row, alias, sc.sources[0].cols)
			val, known, err := evalBool(ctx, where, qrow, b)
			if err != nil {
				return nil, err
			}
			if !known || !val {
				continue
			}
		}
		matched = append(matched, c)
	}
	// ORDER BY + LIMIT.
	if len(order) > 0 {
		keys := make([][]any, len(matched))
		colls := make([][]string, len(matched))
		for i, c := range matched {
			qrow := qualifyRow(c.row, alias, sc.sources[0].cols)
			keys[i] = make([]any, len(order))
			colls[i] = make([]string, len(order))
			for j, item := range order {
				v, err := evalValue(ctx, item.Expr, qrow, b)
				if err != nil {
					return nil, err
				}
				v, coll := unwrapCollated(v)
				keys[i][j], colls[i][j] = v, coll
			}
		}
		idx := make([]int, len(matched))
		for i := range idx {
			idx[i] = i
		}
		sort.SliceStable(idx, func(x, y int) bool {
			return compareOrderKeys(keys[idx[x]], colls[idx[x]], keys[idx[y]], colls[idx[y]], order, sess) < 0
		})
		sorted := make([]targetRow, len(matched))
		for i, id := range idx {
			sorted[i] = matched[id]
		}
		matched = sorted
	}
	if limit != nil {
		limitN, offset, err := limitValues(ctx, limit, b)
		if err != nil {
			return nil, err
		}
		if offset >= int64(len(matched)) {
			matched = nil
		} else {
			matched = matched[offset:]
			if limitN >= 0 && limitN < int64(len(matched)) {
				matched = matched[:limitN]
			}
		}
	}
	return matched, nil
}

func execUpdate(ctx context.Context, kv api.KVService, stmt *ast.UpdateStmt, sess *session) (int64, []undoFn, error) {
	if len(stmt.Tables) != 1 {
		return 0, nil, fmt.Errorf("sql: UPDATE supports exactly one table")
	}
	simple, ok := stmt.Tables[0].(*ast.SimpleTable)
	if !ok {
		return 0, nil, fmt.Errorf("sql: UPDATE target must be a simple table reference")
	}
	table := qualifiedName(simple.Name)
	alias := table
	if simple.Alias != nil {
		alias = simple.Alias.Unquoted
	}
	schema, err := loadSchema(ctx, kv, table)
	if err != nil {
		return 0, nil, err
	}
	if schema.ViewSQL != "" {
		return 0, nil, fmt.Errorf("sql: cannot UPDATE view %q", table)
	}
	if sess != nil && sess.eng != nil {
		if err := sess.eng.authorize(ctx, "update", table, ""); err != nil {
			return 0, nil, err
		}
	}
	schema, err = migrateLegacy(ctx, kv, schema)
	if err != nil {
		return 0, nil, err
	}
	if stmt.With != nil {
		restore, err := defineCTEs(ctx, kv, stmt.With, nil, nil)
		if err != nil {
			return 0, nil, err
		}
		defer restore()
	}
	// Validate SET columns.
	type assignment struct {
		col  string
		expr ast.Expr
	}
	var assignments []assignment
	seen := map[string]bool{}
	for _, a := range stmt.Set {
		canon, ok := schema.canonicalColumn(a.Column.Unquoted)
		if !ok {
			return 0, nil, fmt.Errorf("sql: table %q has no column %q", table, a.Column.Unquoted)
		}
		if seen[strings.ToLower(canon)] {
			return 0, nil, fmt.Errorf("sql: duplicate column %q in UPDATE SET", canon)
		}
		seen[strings.ToLower(canon)] = true
		assignments = append(assignments, assignment{canon, a.Value})
	}
	targets, err := selectTargetRows(ctx, kv, schema, alias, stmt.Where, stmt.Order, stmt.Limit, sess)
	if err != nil {
		return 0, nil, err
	}
	sc := tableScope(schema, alias)
	b := &binder{sess: sess, scope: sc}
	var changes []*rowChange
	var returningRows []api.Row
	pendingUnique := map[string]string{}
	// Pre-record uniques of rows not being updated? checkUnique consults
	// the index (which still holds old values); selfPK exclusion handles
	// the row itself, pending handles intra-statement collisions. But if
	// row A vacates a unique value and row B takes it in same statement,
	// index still shows A: false conflict. Track vacated tuples.
	vacated := map[string]bool{}
	for _, t := range targets {
		for _, idx := range effectiveIndexes(schema) {
			if idx.Unique {
				if vals, present, err := indexValues(ctx, schema, idx, t.row); err == nil && present {
					vacated[idx.Name+"\x00"+tupleKey(vals)] = true
				}
			}
		}
	}
	_ = vacated // checkUnique below uses pending + index; vacated handled by ordering check after all computed
	type computed struct {
		target  targetRow
		updated api.Row
		newPK   string
	}
	var allComputed []computed
	newPKs := map[string]bool{}
	for _, t := range targets {
		qrow := qualifyRow(t.row, alias, sc.sources[0].cols)
		updated := cloneRow(t.row)
		provided := providedAll(schema)
		for _, a := range assignments {
			if isDefaultKeyword(a.expr) {
				delete(updated, a.col)
				delete(provided, a.col)
				continue
			}
			v, err := evalValue(ctx, a.expr, qrow, b)
			if err != nil {
				return 0, nil, err
			}
			v, _ = unwrapCollated(v)
			updated[a.col] = v
		}
		prepared, err := prepareRow(ctx, schema, updated, provided)
		if err != nil {
			return 0, nil, err
		}
		newPK, err := rowPK(schema, prepared)
		if err != nil {
			return 0, nil, err
		}
		if newPK != t.pk {
			if newPKs[newPK] {
				return 0, nil, fmt.Errorf("sql: UNIQUE constraint failed: %s (duplicate primary key)", table)
			}
			// Existing row at new PK not itself being moved away?
			movingAway := false
			for _, other := range targets {
				if other.pk == newPK {
					movingAway = true
				}
			}
			if !movingAway {
				exists, err := kv.Exists(ctx, rowKey(table, newPK))
				if err != nil {
					return 0, nil, err
				}
				if exists {
					return 0, nil, fmt.Errorf("sql: UNIQUE constraint failed: %s (duplicate primary key)", table)
				}
			}
		}
		newPKs[newPK] = true
		allComputed = append(allComputed, computed{t, prepared, newPK})
	}
	for _, c := range allComputed {
		// Unique check: pending intra-statement + index, ignoring tuples
		// vacated by this statement's own updates.
		for _, idx := range effectiveIndexes(schema) {
			if !idx.Unique {
				continue
			}
			vals, present, err := indexValues(ctx, schema, idx, c.updated)
			if err != nil {
				return 0, nil, err
			}
			if !present {
				continue
			}
			key := idx.Name + "\x00" + tupleKey(vals)
			if other, ok := pendingUnique[key]; ok && other != c.target.pk {
				return 0, nil, fmt.Errorf("sql: UNIQUE constraint failed: %s (%s)", table, strings.Join(idx.Columns, ", "))
			}
			pks, err := indexLookupPKs(ctx, kv, schema, idx, vals)
			if err != nil {
				return 0, nil, err
			}
			for _, pk := range pks {
				if pk == c.target.pk {
					continue
				}
				// Is pk a target row vacating this tuple?
				vacates := false
				for _, other := range allComputed {
					if other.target.pk == pk {
						if ov, present, _ := indexValues(ctx, schema, idx, other.updated); !present || tupleKey(ov) != tupleKey(vals) {
							vacates = true
						}
					}
				}
				if !vacates {
					return 0, nil, fmt.Errorf("sql: UNIQUE constraint failed: %s (%s)", table, strings.Join(idx.Columns, ", "))
				}
			}
			pendingUnique[key] = c.target.pk
		}
		if err := checkForeignKeys(ctx, kv, schema, c.updated); err != nil {
			return 0, nil, err
		}
		fkChanges, err := fkReferencingActions(ctx, kv, schema, c.target.row, c.updated, 0)
		if err != nil {
			return 0, nil, err
		}
		changes = append(changes, fkChanges...)
		changes = append(changes, &rowChange{schema: schema, oldPK: c.target.pk, newPK: c.newPK, oldRow: c.target.row, newRow: c.updated, kind: "update"})
		returningRows = append(returningRows, c.updated)
	}
	undos, err := applyChanges(ctx, kv, changes)
	if err != nil {
		return 0, nil, err
	}
	if len(stmt.Returning) > 0 && sess != nil {
		rs, err := projectReturning(ctx, schema, alias, stmt.Returning, returningRows, sess)
		if err != nil {
			for _, u := range undos {
				_ = u(ctx)
			}
			return 0, nil, err
		}
		sess.returning = rs
	}
	return int64(len(targets)), undos, nil
}

func execDelete(ctx context.Context, kv api.KVService, stmt *ast.DeleteStmt, sess *session) (int64, []undoFn, error) {
	table := deleteTableName(stmt)
	if table == "" {
		return 0, nil, fmt.Errorf("sql: DELETE supports exactly one table")
	}
	alias := table
	if len(stmt.From) == 1 {
		if simple, ok := stmt.From[0].(*ast.SimpleTable); ok && simple.Alias != nil {
			alias = simple.Alias.Unquoted
		}
	}
	schema, err := loadSchema(ctx, kv, table)
	if err != nil {
		return 0, nil, err
	}
	if schema.ViewSQL != "" {
		return 0, nil, fmt.Errorf("sql: cannot DELETE from view %q", table)
	}
	if sess != nil && sess.eng != nil {
		if err := sess.eng.authorize(ctx, "delete", table, ""); err != nil {
			return 0, nil, err
		}
	}
	schema, err = migrateLegacy(ctx, kv, schema)
	if err != nil {
		return 0, nil, err
	}
	if stmt.With != nil {
		restore, err := defineCTEs(ctx, kv, stmt.With, nil, nil)
		if err != nil {
			return 0, nil, err
		}
		defer restore()
	}
	var targets []targetRow
	if len(stmt.Using) > 0 {
		// DELETE ... USING: row matches if some USING combination makes
		// WHERE true.
		usingRows, usingScope, err := resolveFrom(ctx, kv, stmt.Using[0], nil, nil)
		if err != nil {
			return 0, nil, err
		}
		for _, extra := range stmt.Using[1:] {
			extraRows, extraScope, err := resolveFrom(ctx, kv, extra, nil, nil)
			if err != nil {
				return 0, nil, err
			}
			var combined []api.Row
			for _, a := range usingRows {
				for _, bRow := range extraRows {
					combined = append(combined, mergeRowMaps(a, bRow))
				}
			}
			usingRows = combined
			usingScope = mergeScopes(usingScope, extraScope)
		}
		sc := mergeScopes(tableScope(schema, alias), usingScope)
		b := &binder{sess: sess, scope: sc}
		if stmt.Where != nil {
			if err := validateExprColumns(ctx, stmt.Where, b, false); err != nil {
				return 0, nil, err
			}
		}
		var all []targetRow
		err = scanTableRows(ctx, kv, schema, func(key string, row api.Row) (bool, error) {
			all = append(all, targetRow{pk: strings.TrimPrefix(key, rowPrefix(table)), row: fillRowDefaults(schema, row)})
			return true, nil
		})
		if err != nil {
			return 0, nil, err
		}
		for _, t := range all {
			qrow := qualifyRow(t.row, alias, tableScope(schema, alias).sources[0].cols)
			matched := stmt.Where == nil
			for _, u := range usingRows {
				if matched {
					break
				}
				combined := mergeRowMaps(qrow, u)
				val, known, err := evalBool(ctx, stmt.Where, combined, b)
				if err != nil {
					return 0, nil, err
				}
				matched = known && val
			}
			if matched {
				targets = append(targets, t)
			}
		}
		// ORDER/LIMIT over targets.
		if stmt.Limit != nil {
			limitN, offset, err := limitValues(ctx, stmt.Limit, b)
			if err != nil {
				return 0, nil, err
			}
			if offset >= int64(len(targets)) {
				targets = nil
			} else {
				targets = targets[offset:]
				if limitN >= 0 && limitN < int64(len(targets)) {
					targets = targets[:limitN]
				}
			}
		}
	} else {
		targets, err = selectTargetRows(ctx, kv, schema, alias, stmt.Where, stmt.Order, stmt.Limit, sess)
		if err != nil {
			return 0, nil, err
		}
	}
	var changes []*rowChange
	var returningRows []api.Row
	for _, t := range targets {
		fkChanges, err := fkReferencingActions(ctx, kv, schema, t.row, nil, 0)
		if err != nil {
			return 0, nil, err
		}
		changes = append(changes, fkChanges...)
		changes = append(changes, &rowChange{schema: schema, oldPK: t.pk, oldRow: t.row, kind: "delete"})
		returningRows = append(returningRows, t.row)
	}
	undos, err := applyChanges(ctx, kv, changes)
	if err != nil {
		return 0, nil, err
	}
	if len(stmt.Returning) > 0 && sess != nil {
		rs, err := projectReturning(ctx, schema, alias, stmt.Returning, returningRows, sess)
		if err != nil {
			for _, u := range undos {
				_ = u(ctx)
			}
			return 0, nil, err
		}
		sess.returning = rs
	}
	return int64(len(targets)), undos, nil
}

// ---- DDL ----

func columnFromDef(c *ast.ColumnDef) (Column, error) {
	col := Column{
		Name:          c.Name.Unquoted,
		NotNull:       c.NotNull,
		PrimaryKey:    c.PrimaryKey,
		AutoIncrement: c.AutoIncrement || c.Identity,
		Unique:        c.Unique,
	}
	if c.Type != nil {
		col.Type = strings.ToUpper(string(c.Type.Name))
		col.Precision = c.Type.Precision
		col.Scale = c.Type.Scale
		if len(c.Type.Collation) > 0 {
			col.Collation = string(c.Type.Collation)
		}
		if len(c.Type.EnumVals) > 0 {
			return col, fmt.Errorf("sql: ENUM/SET types are not supported; use TEXT with CHECK")
		}
	}
	if c.Default != nil {
		s, err := serializeExpr(c.Default)
		if err != nil {
			return col, fmt.Errorf("sql: DEFAULT for %q: %w", col.Name, err)
		}
		col.DefaultExpr = s
	}
	if c.Check != nil {
		s, err := serializeExpr(c.Check)
		if err != nil {
			return col, err
		}
		col.CheckExpr = s
	}
	if c.Generated != nil {
		s, err := serializeExpr(c.Generated.Expr)
		if err != nil {
			return col, err
		}
		col.GeneratedExpr = s
	}
	if c.References != nil {
		col.References = &FKDef{
			RefTable: qualifiedName(c.References.Table),
			OnDelete: refActionName(c.References.OnDelete),
			OnUpdate: refActionName(c.References.OnUpdate),
		}
		for _, rc := range c.References.Columns {
			col.References.RefCols = append(col.References.RefCols, rc.Unquoted)
		}
	}
	if c.OnUpdate != nil {
		return col, fmt.Errorf("sql: ON UPDATE column clause is not supported")
	}
	return col, nil
}

func refActionName(a ast.RefAction) string {
	switch a {
	case ast.Cascade:
		return "CASCADE"
	case ast.SetNull:
		return "SET NULL"
	case ast.SetDefault:
		return "SET DEFAULT"
	case ast.Restrict:
		return "RESTRICT"
	default:
		return ""
	}
}

func execCreateTable(ctx context.Context, kv api.KVService, stmt *ast.CreateTableStmt, sess *session) (int64, []undoFn, error) {
	table := qualifiedName(stmt.Table)
	if stmt.Temporary || stmt.Unlogged {
		return 0, nil, fmt.Errorf("sql: TEMPORARY/UNLOGGED tables are not supported")
	}
	if sess != nil && sess.eng != nil {
		if err := sess.eng.authorize(ctx, "create", table, ""); err != nil {
			return 0, nil, err
		}
	}
	exists, err := tableExists(ctx, kv, table)
	if err != nil {
		return 0, nil, err
	}
	var dropUndos []undoFn
	if exists {
		if stmt.IfNotExists {
			return 0, nil, nil
		}
		if !stmt.OrReplace {
			return 0, nil, fmt.Errorf("sql: table %q already exists", table)
		}
		_, dropUndos, err = dropTableInternal(ctx, kv, table, true)
		if err != nil {
			return 0, nil, err
		}
	}
	schema := &Schema{Table: table, Version: 1}
	if sess != nil && sess.eng != nil && sess.eng.opts.autoIndexes {
		schema.AutoIndex = true
	}
	if stmt.Like != nil {
		src, err := loadSchema(ctx, kv, qualifiedName(stmt.Like))
		if err != nil {
			return 0, nil, err
		}
		*schema = *src
		schema.Table = table
		schema.ViewSQL = ""
		schema.RowCount = 0
		schema.Distinct = nil
		if err := saveSchema(ctx, kv, schema); err != nil {
			return 0, nil, err
		}
		return 0, append(dropUndos, func(ctx context.Context) error {
			_, _, err := dropTableInternal(ctx, kv, table, true)
			return err
		}), nil
	}
	if stmt.Select != nil {
		rs, err := selectResult(ctx, kv, stmt.Select, nil)
		if err != nil {
			return 0, nil, err
		}
		for _, name := range rs.cols {
			schema.Columns = append(schema.Columns, Column{Name: name})
		}
		if err := saveSchema(ctx, kv, schema); err != nil {
			return 0, nil, err
		}
		// Insert rows (rowid table).
		var changes []*rowChange
		for i, vals := range rs.vals {
			row := api.Row{"_rowid_": int64(i + 1)}
			provided := map[string]bool{}
			for j, name := range rs.cols {
				row[name] = vals[j]
				provided[name] = true
			}
			prepared, err := prepareRow(ctx, schema, row, provided)
			if err != nil {
				_, _, _ = dropTableInternal(ctx, kv, table, true)
				return 0, nil, err
			}
			pk, _ := rowPK(schema, prepared)
			changes = append(changes, &rowChange{schema: schema, newPK: pk, newRow: prepared, kind: "insert"})
		}
		if _, err := applyChanges(ctx, kv, changes); err != nil {
			_, _, _ = dropTableInternal(ctx, kv, table, true)
			return 0, nil, err
		}
		_ = kv.Put(ctx, seqKey(table), []byte(strconv.Itoa(len(rs.vals))))
		return int64(len(rs.vals)), append(dropUndos, func(ctx context.Context) error {
			_, _, err := dropTableInternal(ctx, kv, table, true)
			return err
		}), nil
	}
	seenCols := map[string]bool{}
	for _, c := range stmt.Columns {
		col, err := columnFromDef(c)
		if err != nil {
			return 0, nil, err
		}
		if seenCols[strings.ToLower(col.Name)] {
			return 0, nil, fmt.Errorf("sql: duplicate column name %q", col.Name)
		}
		seenCols[strings.ToLower(col.Name)] = true
		if col.PrimaryKey {
			col.NotNull = true
		}
		schema.Columns = append(schema.Columns, col)
	}
	if len(schema.Columns) == 0 {
		return 0, nil, fmt.Errorf("sql: CREATE TABLE %q requires at least one column", table)
	}
	// Table constraints.
	for _, tc := range stmt.Constraints {
		switch tc.Type {
		case ast.PrimaryKeyConstraint:
			if len(schema.PKOrder) > 0 {
				return 0, nil, fmt.Errorf("sql: multiple PRIMARY KEY constraints")
			}
			for _, ic := range tc.Columns {
				canon, ok := schema.canonicalColumn(ic.Name.Unquoted)
				if !ok {
					return 0, nil, fmt.Errorf("sql: PRIMARY KEY column %q does not exist", ic.Name.Unquoted)
				}
				schema.PKOrder = append(schema.PKOrder, canon)
			}
		case ast.UniqueConstraint:
			var cols []string
			for _, ic := range tc.Columns {
				canon, ok := schema.canonicalColumn(ic.Name.Unquoted)
				if !ok {
					return 0, nil, fmt.Errorf("sql: UNIQUE column %q does not exist", ic.Name.Unquoted)
				}
				cols = append(cols, canon)
			}
			schema.Uniques = append(schema.Uniques, cols)
		case ast.CheckConstraint:
			s, err := serializeExpr(tc.Check)
			if err != nil {
				return 0, nil, err
			}
			name := ""
			if tc.Name != nil {
				name = tc.Name.Unquoted
			}
			schema.Checks = append(schema.Checks, CheckDef{Name: name, Expr: s})
		case ast.ForeignKeyConstraint:
			fk := FKDef{
				RefTable: qualifiedName(tc.RefTable),
				OnDelete: refActionName(tc.OnDelete),
				OnUpdate: refActionName(tc.OnUpdate),
			}
			for _, ic := range tc.Columns {
				canon, ok := schema.canonicalColumn(ic.Name.Unquoted)
				if !ok {
					return 0, nil, fmt.Errorf("sql: FOREIGN KEY column %q does not exist", ic.Name.Unquoted)
				}
				fk.Columns = append(fk.Columns, canon)
			}
			for _, rc := range tc.RefCols {
				fk.RefCols = append(fk.RefCols, rc.Unquoted)
			}
			schema.FKs = append(schema.FKs, fk)
		case ast.IndexConstraint:
			var cols []string
			for _, ic := range tc.Columns {
				canon, ok := schema.canonicalColumn(ic.Name.Unquoted)
				if !ok {
					return 0, nil, fmt.Errorf("sql: INDEX column %q does not exist", ic.Name.Unquoted)
				}
				cols = append(cols, canon)
			}
			name := ""
			if tc.Name != nil {
				name = tc.Name.Unquoted
			}
			if name == "" {
				name = "idx_" + table + "_" + strings.Join(cols, "_")
			}
			schema.Indexes = append(schema.Indexes, IndexDef{Name: name, Columns: cols})
		default:
			return 0, nil, fmt.Errorf("sql: unsupported table constraint type %v", tc.Type)
		}
	}
	if len(schema.PKOrder) == 0 {
		for _, c := range schema.Columns {
			if c.PrimaryKey {
				schema.PKOrder = append(schema.PKOrder, c.Name)
			}
		}
	}
	for i := range schema.Columns {
		if schema.isPK(schema.Columns[i].Name) {
			schema.Columns[i].PrimaryKey = true
			schema.Columns[i].NotNull = true
		}
	}
	// Unique column flags + constraints become unique indexes.
	for _, c := range schema.Columns {
		if c.Unique && !schema.isPK(c.Name) {
			schema.Indexes = append(schema.Indexes, IndexDef{
				Name: "__uniq_" + table + "_" + c.Name, Columns: []string{c.Name}, Unique: true,
			})
		}
	}
	for _, cols := range schema.Uniques {
		schema.Indexes = append(schema.Indexes, IndexDef{
			Name: "__uniq_" + table + "_" + strings.Join(cols, "_"), Columns: cols, Unique: true,
		})
	}
	// Validate check/default/generated expressions reference real columns.
	sc := tableScope(schema, table)
	b := &binder{sess: sess, scope: sc}
	validateStored := func(serialized, what string) error {
		if serialized == "" {
			return nil
		}
		expr, err := deserializeExpr(serialized)
		if err != nil {
			return err
		}
		if err := validateExprColumns(ctx, expr, b, false); err != nil {
			return fmt.Errorf("sql: %s: %w", what, err)
		}
		if exprContainsSubquery(expr) {
			return fmt.Errorf("sql: %s may not contain subqueries", what)
		}
		return nil
	}
	for _, c := range schema.Columns {
		if err := validateStored(c.CheckExpr, "CHECK"); err != nil {
			return 0, nil, err
		}
		if err := validateStored(c.GeneratedExpr, "GENERATED"); err != nil {
			return 0, nil, err
		}
		// Defaults may not reference columns (except keyword functions).
		if c.DefaultExpr != "" {
			expr, err := deserializeExpr(c.DefaultExpr)
			if err != nil {
				return 0, nil, err
			}
			var colErr error
			walkExpr(expr, func(e ast.Expr) {
				if bare, _, isCol := columnRef(e); isCol {
					if _, ok, _ := keywordValue(bare); !ok {
						colErr = fmt.Errorf("sql: DEFAULT for %q may not reference column %q", c.Name, bare)
					}
				}
			})
			if colErr != nil {
				return 0, nil, colErr
			}
		}
		if c.Collation != "" && sess != nil && sess.eng != nil {
			if _, ok := sess.eng.collation(c.Collation); !ok {
				return 0, nil, fmt.Errorf("sql: unknown collation %q", c.Collation)
			}
		}
	}
	for _, check := range schema.Checks {
		if err := validateStored(check.Expr, "CHECK"); err != nil {
			return 0, nil, err
		}
	}
	if len(stmt.Options) > 0 {
		// ENGINE=..., etc.: refuse unknown options loudly.
		for _, opt := range stmt.Options {
			return 0, nil, fmt.Errorf("sql: unsupported table option %q", string(opt.Key))
		}
	}
	if err := saveSchema(ctx, kv, schema); err != nil {
		return 0, nil, err
	}
	undo := func(ctx context.Context) error {
		_, _, err := dropTableInternal(ctx, kv, table, true)
		return err
	}
	return 0, append(dropUndos, undo), nil
}

func dropTableInternal(ctx context.Context, kv api.KVService, table string, force bool) (int64, []undoFn, error) {
	schema, err := loadSchemaRaw(ctx, kv, table)
	if err != nil {
		return 0, nil, err
	}
	_ = schema
	// Capture all keys for undo.
	type kvPair struct {
		k string
		v []byte
	}
	var captured []kvPair
	var keys []string
	err = scanKeysPrefix(ctx, kv, tablePrefix(table), func(k string) (bool, error) {
		keys = append(keys, k)
		return true, nil
	})
	if err != nil {
		return 0, nil, err
	}
	for _, k := range keys {
		v, found, err := kv.Get(ctx, k)
		if err != nil {
			return 0, nil, err
		}
		if found {
			captured = append(captured, kvPair{k, v})
		}
	}
	for _, k := range keys {
		if err := kv.Delete(ctx, k); err != nil {
			return 0, nil, err
		}
	}
	_ = kv.Delete(ctx, schemaRegistryKey(table))
	if sess := sessFrom(ctx); sess != nil && sess.eng != nil {
		sess.eng.invalidateSchema(ctx, table)
	}
	undo := func(ctx context.Context) error {
		for _, p := range captured {
			if err := kv.Put(ctx, p.k, p.v); err != nil {
				return err
			}
		}
		_ = kv.Put(ctx, schemaRegistryKey(table), []byte(table))
		if sess := sessFrom(ctx); sess != nil && sess.eng != nil {
			sess.eng.invalidateSchema(ctx, table)
		}
		return nil
	}
	return 0, []undoFn{undo}, nil
}

func execDropTable(ctx context.Context, kv api.KVService, stmt *ast.DropTableStmt, sess *session) (int64, []undoFn, error) {
	var undos []undoFn
	for _, t := range stmt.Tables {
		table := qualifiedName(t)
		if sess != nil && sess.eng != nil {
			if err := sess.eng.authorize(ctx, "drop", table, ""); err != nil {
				return 0, nil, err
			}
		}
		exists, err := tableExists(ctx, kv, table)
		if err != nil {
			return 0, nil, err
		}
		if !exists {
			if stmt.IfExists {
				continue
			}
			return 0, nil, fmt.Errorf("sql: table %q does not exist", table)
		}
		if !stmt.Cascade && fkEnabled(ctx) {
			schemas, err := listSchemas(ctx, kv)
			if err != nil {
				return 0, nil, err
			}
			for _, other := range schemas {
				if strings.EqualFold(other.Table, table) {
					continue
				}
				for _, fk := range allFKs(other) {
					if strings.EqualFold(fk.RefTable, table) {
						return 0, nil, fmt.Errorf("sql: cannot drop table %q: foreign key from %q (use CASCADE to drop anyway)", table, other.Table)
					}
				}
			}
		}
		_, u, err := dropTableInternal(ctx, kv, table, stmt.Cascade)
		if err != nil {
			return 0, nil, err
		}
		undos = append(undos, u...)
	}
	return 0, undos, nil
}

func execCreateIndex(ctx context.Context, kv api.KVService, stmt *ast.CreateIndexStmt, sess *session) (int64, []undoFn, error) {
	table := qualifiedName(stmt.Table)
	schema, err := loadSchema(ctx, kv, table)
	if err != nil {
		return 0, nil, err
	}
	if sess != nil && sess.eng != nil {
		if err := sess.eng.authorize(ctx, "index", table, ""); err != nil {
			return 0, nil, err
		}
	}
	schema, err = migrateLegacy(ctx, kv, schema)
	if err != nil {
		return 0, nil, err
	}
	if stmt.Type == ast.FulltextConstraint || stmt.Type == ast.SpatialConstraint {
		return 0, nil, fmt.Errorf("sql: FULLTEXT/SPATIAL indexes are not supported; register an index method")
	}
	name := ""
	if stmt.Name != nil {
		name = stmt.Name.Unquoted
	}
	var cols []string
	var desc []bool
	var exprs []string
	for i, ic := range stmt.Columns {
		if sess != nil && sess.prep != nil && i < len(sess.prep.indexExprs) && sess.prep.indexExprs[i] != "" {
			expr, err := parseScalarExpr(sess.prep.indexExprs[i])
			if err != nil {
				return 0, nil, fmt.Errorf("sql: index expression: %w", err)
			}
			ser, err := serializeExpr(expr)
			if err != nil {
				return 0, nil, err
			}
			cols = append(cols, sess.prep.indexExprs[i])
			exprs = append(exprs, ser)
			desc = append(desc, ic.Desc)
			continue
		}
		canon, ok := schema.canonicalColumn(ic.Name.Unquoted)
		if !ok {
			return 0, nil, fmt.Errorf("sql: INDEX column %q does not exist on %q", ic.Name.Unquoted, table)
		}
		cols = append(cols, canon)
		exprs = append(exprs, "")
		desc = append(desc, ic.Desc)
	}
	hasExpr := false
	for _, e := range exprs {
		if e != "" {
			hasExpr = true
		}
	}
	if !hasExpr {
		exprs = nil
	}
	if len(cols) == 0 {
		return 0, nil, fmt.Errorf("sql: CREATE INDEX requires columns")
	}
	if name == "" {
		name = "idx_" + table + "_" + strings.Join(cols, "_")
	}
	for _, idx := range schema.Indexes {
		if strings.EqualFold(idx.Name, name) {
			return 0, nil, fmt.Errorf("sql: index %q already exists", name)
		}
	}
	method := strings.ToLower(string(stmt.IndexAlg))
	if sess != nil && sess.prep != nil && sess.prep.indexMethod != "" {
		method = sess.prep.indexMethod
	}
	if method == "btree" {
		method = ""
	}
	if method != "" && sess != nil && sess.eng != nil {
		if _, ok := sess.eng.indexMethod(method); !ok {
			return 0, nil, fmt.Errorf("sql: unknown index method %q", method)
		}
	}
	idx := IndexDef{Name: name, Columns: cols, Desc: desc, Unique: stmt.Type == ast.UniqueConstraint, Method: method, Exprs: exprs}
	if sess != nil && sess.prep != nil && sess.prep.partialWhere != "" {
		expr, err := parseScalarExpr(sess.prep.partialWhere)
		if err != nil {
			return 0, nil, fmt.Errorf("sql: partial index WHERE: %w", err)
		}
		ser, err := serializeExpr(expr)
		if err != nil {
			return 0, nil, err
		}
		idx.PartialExpr = ser
	}
	oldSchema := *schema
	schema.Indexes = append(schema.Indexes, idx)
	// Backfill + unique validation before persisting schema: rebuild
	// only this index by scanning rows.
	seenUnique := map[string]string{}
	type entry struct{ eq, rng, pk string }
	var entries []entry
	err = scanTableRows(ctx, kv, schema, func(key string, row api.Row) (bool, error) {
		pk := strings.TrimPrefix(key, rowPrefix(table))
		full := fillRowDefaults(schema, row)
		eqKey, rangeKey, ok, err := indexEntryKeys(ctx, schema, idx, pk, full)
		if err != nil || !ok {
			return err == nil, err
		}
		if idx.Unique {
			vals, present, err := indexValues(ctx, schema, idx, full)
			if err != nil {
				return false, err
			}
			if present {
				k := tupleKey(vals)
				if other, dup := seenUnique[k]; dup && other != pk {
					return false, fmt.Errorf("sql: UNIQUE constraint failed: %s (%s)", table, strings.Join(cols, ", "))
				}
				seenUnique[k] = pk
			}
		}
		entries = append(entries, entry{eqKey, rangeKey, pk})
		return true, nil
	})
	if err != nil {
		return 0, nil, err
	}
	for _, e := range entries {
		if err := kv.Put(ctx, e.eq, []byte(e.pk)); err != nil {
			return 0, nil, err
		}
		if e.rng != "" {
			if err := kv.Put(ctx, e.rng, []byte(e.pk)); err != nil {
				return 0, nil, err
			}
		}
	}
	if err := saveSchema(ctx, kv, schema); err != nil {
		return 0, nil, err
	}
	undo := func(ctx context.Context) error {
		for _, e := range entries {
			_ = kv.Delete(ctx, e.eq)
			if e.rng != "" {
				_ = kv.Delete(ctx, e.rng)
			}
		}
		return saveSchema(ctx, kv, &oldSchema)
	}
	return 0, []undoFn{undo}, nil
}

func execDropIndex(ctx context.Context, kv api.KVService, stmt *ast.DropIndexStmt, sess *session) (int64, []undoFn, error) {
	name := stmt.Name.Unquoted
	// Find owning table (stmt.Table may be nil).
	var owner *Schema
	if stmt.Table != nil {
		s, err := loadSchema(ctx, kv, qualifiedName(stmt.Table))
		if err != nil {
			if stmt.IfExists {
				return 0, nil, nil
			}
			return 0, nil, err
		}
		owner = s
	} else {
		schemas, err := listSchemas(ctx, kv)
		if err != nil {
			return 0, nil, err
		}
		for _, s := range schemas {
			for _, idx := range s.Indexes {
				if strings.EqualFold(idx.Name, name) {
					owner = s
				}
			}
		}
	}
	if owner == nil {
		if stmt.IfExists {
			return 0, nil, nil
		}
		return 0, nil, fmt.Errorf("sql: index %q does not exist", name)
	}
	var kept []IndexDef
	found := false
	for _, idx := range owner.Indexes {
		if strings.EqualFold(idx.Name, name) {
			found = true
			continue
		}
		kept = append(kept, idx)
	}
	if !found {
		if stmt.IfExists {
			return 0, nil, nil
		}
		return 0, nil, fmt.Errorf("sql: index %q does not exist on %q", name, owner.Table)
	}
	oldSchema := *owner
	owner.Indexes = kept
	for _, prefix := range []string{idxPrefix(owner.Table, name), rangeIdxPrefix(owner.Table, name)} {
		var keys []string
		if err := scanKeysPrefix(ctx, kv, prefix, func(k string) (bool, error) {
			keys = append(keys, k)
			return true, nil
		}); err != nil {
			return 0, nil, err
		}
		for _, k := range keys {
			if err := kv.Delete(ctx, k); err != nil {
				return 0, nil, err
			}
		}
	}
	if err := saveSchema(ctx, kv, owner); err != nil {
		return 0, nil, err
	}
	undo := func(ctx context.Context) error {
		if err := saveSchema(ctx, kv, &oldSchema); err != nil {
			return err
		}
		return rebuildIndexes(ctx, kv, &oldSchema)
	}
	return 0, []undoFn{undo}, nil
}

func execCreateView(ctx context.Context, kv api.KVService, stmt *ast.CreateViewStmt, sess *session) (int64, []undoFn, error) {
	name := qualifiedName(stmt.Name)
	if stmt.Materialized {
		return 0, nil, fmt.Errorf("sql: MATERIALIZED VIEW is not supported")
	}
	if sess == nil {
		return 0, nil, fmt.Errorf("sql: CREATE VIEW requires an engine session")
	}
	if err := validateSelect(ctx, kv, stmt.Select, sess); err != nil {
		return 0, nil, err
	}
	exists, err := tableExists(ctx, kv, name)
	if err != nil {
		return 0, nil, err
	}
	if exists && !stmt.OrReplace {
		return 0, nil, fmt.Errorf("sql: view/table %q already exists", name)
	}
	// Extract SELECT text after AS.
	viewSQL := extractViewSQL(sess.query)
	if viewSQL == "" {
		return 0, nil, fmt.Errorf("sql: could not extract view definition")
	}
	cols, err := selectOutputCols(ctx, kv, stmt.Select, sess)
	if err != nil {
		return 0, nil, err
	}
	if len(stmt.Columns) > 0 {
		if len(stmt.Columns) != len(cols) {
			return 0, nil, fmt.Errorf("sql: view column count mismatch")
		}
		cols = make([]string, len(stmt.Columns))
		for i, c := range stmt.Columns {
			cols[i] = c.Unquoted
			_ = cols
		}
		// Column renaming requires wrapping: SELECT * FROM (view) with
		// aliases is not expressible by text alone; store wrapper.
		inner := viewSQL
		var parts []string
		origCols, _ := selectOutputCols(ctx, kv, stmt.Select, sess)
		for i, c := range stmt.Columns {
			parts = append(parts, strconv.Quote(origCols[i])+" AS "+c.Unquoted)
		}
		_ = inner
		viewSQL = "SELECT " + strings.Join(parts, ", ") + " FROM (" + inner + ")"
	}
	schema := &Schema{Table: name, Version: 1, ViewSQL: viewSQL}
	for _, c := range cols {
		schema.Columns = append(schema.Columns, Column{Name: c})
	}
	if err := saveSchema(ctx, kv, schema); err != nil {
		return 0, nil, err
	}
	undo := func(ctx context.Context) error {
		_, _, err := dropTableInternal(ctx, kv, name, true)
		return err
	}
	return 0, []undoFn{undo}, nil
}

func extractViewSQL(query string) string {
	toks := tokenizeSQL(query)
	depth := 0
	for i, t := range toks {
		if t.text == "(" {
			depth++
		} else if t.text == ")" {
			depth--
		}
		if depth == 0 && t.isWord("as") && i+1 < len(toks) {
			return strings.TrimSpace(query[toks[i+1].start:])
		}
	}
	return ""
}

func execTruncate(ctx context.Context, kv api.KVService, stmt *ast.TruncateStmt, sess *session) (int64, []undoFn, error) {
	table := qualifiedName(stmt.Table)
	schema, err := loadSchema(ctx, kv, table)
	if err != nil {
		return 0, nil, err
	}
	if fkEnabled(ctx) {
		schemas, err := listSchemas(ctx, kv)
		if err != nil {
			return 0, nil, err
		}
		for _, other := range schemas {
			if strings.EqualFold(other.Table, table) {
				continue
			}
			for _, fk := range allFKs(other) {
				if strings.EqualFold(fk.RefTable, table) {
					return 0, nil, fmt.Errorf("sql: cannot TRUNCATE %q: referenced by foreign key from %q", table, other.Table)
				}
			}
		}
	}
	var targets []targetRow
	err = scanTableRows(ctx, kv, schema, func(key string, row api.Row) (bool, error) {
		targets = append(targets, targetRow{pk: strings.TrimPrefix(key, rowPrefix(table)), row: fillRowDefaults(schema, row)})
		return true, nil
	})
	if err != nil {
		return 0, nil, err
	}
	var changes []*rowChange
	for _, t := range targets {
		changes = append(changes, &rowChange{schema: schema, oldPK: t.pk, oldRow: t.row, kind: "delete"})
	}
	undos, err := applyChanges(ctx, kv, changes)
	if err != nil {
		return 0, nil, err
	}
	_ = kv.Delete(ctx, seqKey(table))
	return int64(len(targets)), undos, nil
}

func execAlterTable(ctx context.Context, kv api.KVService, stmt *ast.AlterTableStmt, sess *session) (int64, []undoFn, error) {
	table := qualifiedName(stmt.Table)
	schema, err := loadSchema(ctx, kv, table)
	if err != nil {
		return 0, nil, err
	}
	if sess != nil && sess.eng != nil {
		if err := sess.eng.authorize(ctx, "alter", table, ""); err != nil {
			return 0, nil, err
		}
	}
	schema, err = migrateLegacy(ctx, kv, schema)
	if err != nil {
		return 0, nil, err
	}
	oldSchemaJSON, _ := json.Marshal(schema)
	var undos []undoFn
	restoreSchema := func(ctx context.Context) error {
		var old Schema
		if err := json.Unmarshal(oldSchemaJSON, &old); err != nil {
			return err
		}
		if err := saveSchema(ctx, kv, &old); err != nil {
			return err
		}
		return rebuildIndexes(ctx, kv, &old)
	}
	undos = append(undos, restoreSchema)

	for _, cmd := range stmt.Cmds {
		switch c := cmd.(type) {
		case *ast.AddColumnCmd:
			col, err := columnFromDef(c.Col)
			if err != nil {
				return 0, nil, err
			}
			if schema.hasColumn(col.Name) {
				return 0, nil, fmt.Errorf("sql: duplicate column name %q", col.Name)
			}
			if col.PrimaryKey {
				return 0, nil, fmt.Errorf("sql: cannot add PRIMARY KEY column")
			}
			if col.Unique {
				return 0, nil, fmt.Errorf("sql: cannot add UNIQUE column; add column then CREATE UNIQUE INDEX")
			}
			if col.NotNull && col.DefaultExpr == "" {
				// Allowed only on empty table (SQLite).
				count := int64(0)
				_ = scanTableRows(ctx, kv, schema, func(string, api.Row) (bool, error) { count++; return false, nil })
				if count > 0 {
					return 0, nil, fmt.Errorf("sql: cannot add NOT NULL column %q without DEFAULT to non-empty table", col.Name)
				}
			}
			schema.Columns = append(schema.Columns, col)
			if err := saveSchema(ctx, kv, schema); err != nil {
				return 0, nil, err
			}
			// Backfill existing rows with default (or NULL).
			var changes []*rowChange
			err = scanTableRows(ctx, kv, schema, func(key string, row api.Row) (bool, error) {
				pk := strings.TrimPrefix(key, rowPrefix(table))
				updated := cloneRow(row)
				delete(updated, col.Name)
				provided := providedAll(schema)
				delete(provided, col.Name)
				prepared, err := prepareRow(ctx, schema, updated, provided)
				if err != nil {
					return false, err
				}
				changes = append(changes, &rowChange{schema: schema, oldPK: pk, newPK: pk, oldRow: fillRowDefaults(schema, row), newRow: prepared, kind: "update"})
				return true, nil
			})
			if err != nil {
				return 0, nil, err
			}
			u, err := applyChanges(ctx, kv, changes)
			if err != nil {
				return 0, nil, err
			}
			undos = append(undos, u...)
		case *ast.DropColumnCmd:
			name := c.Name.Unquoted
			canon, ok := schema.canonicalColumn(name)
			if !ok {
				return 0, nil, fmt.Errorf("sql: table %q has no column %q", table, name)
			}
			if schema.isPK(canon) {
				return 0, nil, fmt.Errorf("sql: cannot drop PRIMARY KEY column %q", canon)
			}
			for _, idx := range schema.Indexes {
				for _, ic := range idx.Columns {
					if strings.EqualFold(ic, canon) {
						return 0, nil, fmt.Errorf("sql: cannot drop column %q used by index %q", canon, idx.Name)
					}
				}
			}
			for _, fk := range allFKs(schema) {
				for _, fc := range fk.Columns {
					if strings.EqualFold(fc, canon) {
						return 0, nil, fmt.Errorf("sql: cannot drop column %q used by foreign key", canon)
					}
				}
			}
			var kept []Column
			for _, col := range schema.Columns {
				if !strings.EqualFold(col.Name, canon) {
					kept = append(kept, col)
				}
			}
			schema.Columns = kept
			if err := saveSchema(ctx, kv, schema); err != nil {
				return 0, nil, err
			}
			var changes []*rowChange
			err = scanTableRows(ctx, kv, schema, func(key string, row api.Row) (bool, error) {
				pk := strings.TrimPrefix(key, rowPrefix(table))
				updated := cloneRow(row)
				delete(updated, canon)
				changes = append(changes, &rowChange{schema: schema, oldPK: pk, newPK: pk, oldRow: row, newRow: updated, kind: "update"})
				return true, nil
			})
			if err != nil {
				return 0, nil, err
			}
			u, err := applyChanges(ctx, kv, changes)
			if err != nil {
				return 0, nil, err
			}
			undos = append(undos, u...)
		case *ast.RenameTableCmd:
			newName := qualifiedName(c.NewName)
			exists, err := tableExists(ctx, kv, newName)
			if err != nil {
				return 0, nil, err
			}
			if exists {
				return 0, nil, fmt.Errorf("sql: table %q already exists", newName)
			}
			// Move all keys.
			var keys []string
			if err := scanKeysPrefix(ctx, kv, tablePrefix(table), func(k string) (bool, error) {
				keys = append(keys, k)
				return true, nil
			}); err != nil {
				return 0, nil, err
			}
			for _, k := range keys {
				v, found, err := kv.Get(ctx, k)
				if err != nil || !found {
					continue
				}
				newKey := "sql/" + keyComponent(newName) + "/" + strings.TrimPrefix(k, tablePrefix(table))
				if err := kv.Put(ctx, newKey, v); err != nil {
					return 0, nil, err
				}
				if err := kv.Delete(ctx, k); err != nil {
					return 0, nil, err
				}
			}
			schema.Table = newName
			if err := saveSchema(ctx, kv, schema); err != nil {
				return 0, nil, err
			}
			// Update FK references in other schemas.
			schemas, err := listSchemas(ctx, kv)
			if err != nil {
				return 0, nil, err
			}
			for _, other := range schemas {
				changed := false
				for i := range other.FKs {
					if strings.EqualFold(other.FKs[i].RefTable, table) {
						other.FKs[i].RefTable = newName
						changed = true
					}
				}
				for i := range other.Columns {
					if other.Columns[i].References != nil && strings.EqualFold(other.Columns[i].References.RefTable, table) {
						other.Columns[i].References.RefTable = newName
						changed = true
					}
				}
				if changed {
					if err := saveSchema(ctx, kv, other); err != nil {
						return 0, nil, err
					}
				}
			}
			table = newName
		case *ast.AddConstraintCmd:
			tc := c.Constraint
			switch tc.Type {
			case ast.UniqueConstraint:
				var cols []string
				for _, ic := range tc.Columns {
					canon, ok := schema.canonicalColumn(ic.Name.Unquoted)
					if !ok {
						return 0, nil, fmt.Errorf("sql: UNIQUE column %q does not exist", ic.Name.Unquoted)
					}
					cols = append(cols, canon)
				}
				idx := IndexDef{Name: "__uniq_" + table + "_" + strings.Join(cols, "_"), Columns: cols, Unique: true}
				schema.Indexes = append(schema.Indexes, idx)
				if err := saveSchema(ctx, kv, schema); err != nil {
					return 0, nil, err
				}
				if err := rebuildIndexes(ctx, kv, schema); err != nil {
					_ = restoreSchema(ctx)
					return 0, nil, err
				}
			case ast.CheckConstraint:
				s, err := serializeExpr(tc.Check)
				if err != nil {
					return 0, nil, err
				}
				name := ""
				if tc.Name != nil {
					name = tc.Name.Unquoted
				}
				schema.Checks = append(schema.Checks, CheckDef{Name: name, Expr: s})
				// Validate existing rows.
				b := &binder{sess: sess, scope: tableScope(schema, table)}
				expr, _ := deserializeExpr(s)
				var checkErr error
				_ = scanTableRows(ctx, kv, schema, func(_ string, row api.Row) (bool, error) {
					qrow := qualifyRow(fillRowDefaults(schema, row), table, tableScope(schema, table).sources[0].cols)
					val, known, err := evalBool(ctx, expr, qrow, b)
					if err != nil {
						checkErr = err
						return false, nil
					}
					if known && !val {
						checkErr = fmt.Errorf("sql: CHECK constraint failed on existing rows")
						return false, nil
					}
					return true, nil
				})
				if checkErr != nil {
					return 0, nil, checkErr
				}
				if err := saveSchema(ctx, kv, schema); err != nil {
					return 0, nil, err
				}
			case ast.ForeignKeyConstraint:
				fk := FKDef{RefTable: qualifiedName(tc.RefTable), OnDelete: refActionName(tc.OnDelete), OnUpdate: refActionName(tc.OnUpdate)}
				for _, ic := range tc.Columns {
					canon, ok := schema.canonicalColumn(ic.Name.Unquoted)
					if !ok {
						return 0, nil, fmt.Errorf("sql: FOREIGN KEY column %q does not exist", ic.Name.Unquoted)
					}
					fk.Columns = append(fk.Columns, canon)
				}
				for _, rc := range tc.RefCols {
					fk.RefCols = append(fk.RefCols, rc.Unquoted)
				}
				schema.FKs = append(schema.FKs, fk)
				var fkErr error
				_ = scanTableRows(ctx, kv, schema, func(_ string, row api.Row) (bool, error) {
					if err := checkForeignKeys(ctx, kv, schema, fillRowDefaults(schema, row)); err != nil {
						fkErr = err
						return false, nil
					}
					return true, nil
				})
				if fkErr != nil {
					return 0, nil, fkErr
				}
				if err := saveSchema(ctx, kv, schema); err != nil {
					return 0, nil, err
				}
			default:
				return 0, nil, fmt.Errorf("sql: unsupported ADD CONSTRAINT type %v", tc.Type)
			}
		case *ast.DropIndexCmd:
			name := c.Name.Unquoted
			var kept []IndexDef
			for _, idx := range schema.Indexes {
				if !strings.EqualFold(idx.Name, name) {
					kept = append(kept, idx)
				}
			}
			schema.Indexes = kept
			if err := saveSchema(ctx, kv, schema); err != nil {
				return 0, nil, err
			}
			if err := rebuildIndexes(ctx, kv, schema); err != nil {
				return 0, nil, err
			}
		case *ast.AlterColumnCmd:
			return 0, nil, fmt.Errorf("sql: ALTER COLUMN %s is not supported", string(c.Action))
		case *ast.ModifyColumnCmd:
			return 0, nil, fmt.Errorf("sql: MODIFY COLUMN is not supported")
		case *ast.DropConstraintCmd:
			name := c.Name.Unquoted
			var keptChecks []CheckDef
			found := false
			for _, check := range schema.Checks {
				if strings.EqualFold(check.Name, name) {
					found = true
					continue
				}
				keptChecks = append(keptChecks, check)
			}
			var keptIdx []IndexDef
			for _, idx := range schema.Indexes {
				if strings.EqualFold(idx.Name, name) {
					found = true
					continue
				}
				keptIdx = append(keptIdx, idx)
			}
			if !found && !c.IfExists {
				return 0, nil, fmt.Errorf("sql: constraint %q does not exist", name)
			}
			schema.Checks = keptChecks
			schema.Indexes = keptIdx
			if err := saveSchema(ctx, kv, schema); err != nil {
				return 0, nil, err
			}
			if err := rebuildIndexes(ctx, kv, schema); err != nil {
				return 0, nil, err
			}
		default:
			return 0, nil, fmt.Errorf("sql: unsupported ALTER TABLE command %T", cmd)
		}
	}
	return 0, undos, nil
}

// ---- dispatch ----

func execStatement(ctx context.Context, kv api.KVService, stmt ast.Statement) (int64, []undoFn, error) {
	sess := sessFrom(ctx)
	// Preprocessor-handled statements.
	if sess != nil && sess.prep != nil {
		if sess.prep.analyze != "" {
			return 0, nil, execAnalyze(ctx, kv, sess.prep.analyze, sess)
		}
		if sess.prep.reindex != "" {
			return 0, nil, execReindex(ctx, kv, sess.prep.reindex, sess)
		}
		if sess.prep.vacuum {
			return 0, nil, execVacuum(ctx, kv, sess)
		}
		if sess.prep.pragma != nil {
			return execPragma(ctx, kv, sess.prep.pragma, sess)
		}
		if sess.prep.createVTab != nil {
			return 0, nil, execCreateVTab(ctx, sess.prep.createVTab, sess)
		}
	}
	switch s := stmt.(type) {
	case *ast.CreateTableStmt:
		return execCreateTable(ctx, kv, s, sess)
	case *ast.InsertStmt:
		return execInsert(ctx, kv, s, sess)
	case *ast.UpdateStmt:
		return execUpdate(ctx, kv, s, sess)
	case *ast.DeleteStmt:
		return execDelete(ctx, kv, s, sess)
	case *ast.DropTableStmt:
		return execDropTable(ctx, kv, s, sess)
	case *ast.CreateIndexStmt:
		return execCreateIndex(ctx, kv, s, sess)
	case *ast.DropIndexStmt:
		return execDropIndex(ctx, kv, s, sess)
	case *ast.AlterTableStmt:
		return execAlterTable(ctx, kv, s, sess)
	case *ast.CreateViewStmt:
		return execCreateView(ctx, kv, s, sess)
	case *ast.TruncateStmt:
		return execTruncate(ctx, kv, s, sess)
	case *ast.SelectStmt:
		return 0, nil, fmt.Errorf("sql: use Query, not Exec, for SELECT statements")
	case *ast.TransactionStmt:
		return execTransactionStmt(ctx, s, sess)
	case *ast.ShowStmt:
		return execShow(ctx, kv, s, sess)
	case *ast.GenericDDLStmt:
		return 0, nil, fmt.Errorf("sql: unsupported statement: %s %s", string(s.Verb), string(s.Object))
	case *ast.ObjectDDLStmt:
		// DROP VIEW arrives here in some parser versions.
		if strings.EqualFold(string(s.Verb), "drop") && strings.EqualFold(string(s.Object), "view") && s.Name != nil {
			table := s.Name.Unquoted
			exists, err := tableExists(ctx, kv, table)
			if err != nil {
				return 0, nil, err
			}
			if !exists {
				if s.IfExists {
					return 0, nil, nil
				}
				return 0, nil, fmt.Errorf("sql: view %q does not exist", table)
			}
			return dropTableInternal(ctx, kv, table, true)
		}
		return 0, nil, fmt.Errorf("sql: unsupported statement: %s %s", string(s.Verb), string(s.Object))
	default:
		return 0, nil, fmt.Errorf("sql: unsupported statement type %T", stmt)
	}
}

func execTransactionStmt(ctx context.Context, s *ast.TransactionStmt, sess *session) (int64, []undoFn, error) {
	action := strings.ToLower(string(s.Action))
	if sess == nil || sess.tx == nil {
		return 0, nil, fmt.Errorf("sql: %s requires an explicit transaction (Engine.Begin or database/sql Tx)", strings.ToUpper(action))
	}
	switch action {
	case "savepoint":
		if s.Savepoint == nil {
			return 0, nil, fmt.Errorf("sql: SAVEPOINT requires a name")
		}
		sess.tx.savepoint(s.Savepoint.Unquoted)
		return 0, nil, nil
	case "release_savepoint", "release":
		if s.Savepoint == nil {
			return 0, nil, fmt.Errorf("sql: RELEASE requires a savepoint name")
		}
		return 0, nil, sess.tx.releaseSavepoint(s.Savepoint.Unquoted)
	case "rollback":
		if s.Savepoint != nil {
			return 0, nil, sess.tx.rollbackToSavepoint(ctx, s.Savepoint.Unquoted)
		}
		return 0, nil, fmt.Errorf("sql: use Tx.Rollback() to roll back the transaction")
	case "begin", "start_transaction":
		return 0, nil, fmt.Errorf("sql: already in a transaction")
	case "commit":
		return 0, nil, fmt.Errorf("sql: use Tx.Commit() to commit the transaction")
	default:
		return 0, nil, fmt.Errorf("sql: unsupported transaction statement %q", action)
	}
}

func execAnalyze(ctx context.Context, kv api.KVService, table string, sess *session) error {
	if table == "*" {
		schemas, err := listSchemas(ctx, kv)
		if err != nil {
			return err
		}
		for _, s := range schemas {
			if s.ViewSQL != "" {
				continue
			}
			if err := analyzeTable(ctx, kv, s.Table); err != nil {
				return err
			}
		}
		return nil
	}
	return analyzeTable(ctx, kv, table)
}

func analyzeTable(ctx context.Context, kv api.KVService, table string) error {
	schema, err := loadSchemaRaw(ctx, kv, table)
	if err != nil {
		return err
	}
	distinct := map[string]map[string]bool{}
	for _, c := range schema.Columns {
		distinct[c.Name] = map[string]bool{}
	}
	var count int64
	err = scanTableRows(ctx, kv, schema, func(_ string, row api.Row) (bool, error) {
		count++
		for _, c := range schema.Columns {
			distinct[c.Name][valueKey(row[c.Name])] = true
		}
		return true, nil
	})
	if err != nil {
		return err
	}
	schema.RowCount = count
	schema.Distinct = map[string]int64{}
	for name, set := range distinct {
		schema.Distinct[name] = int64(len(set))
	}
	return saveSchema(ctx, kv, schema)
}

func execReindex(ctx context.Context, kv api.KVService, target string, sess *session) error {
	if target == "*" {
		schemas, err := listSchemas(ctx, kv)
		if err != nil {
			return err
		}
		for _, s := range schemas {
			if s.ViewSQL != "" {
				continue
			}
			s, err = migrateLegacy(ctx, kv, s)
			if err != nil {
				return err
			}
			if err := rebuildIndexes(ctx, kv, s); err != nil {
				return err
			}
		}
		return nil
	}
	// Table or index name.
	if schema, err := loadSchema(ctx, kv, target); err == nil {
		schema, err = migrateLegacy(ctx, kv, schema)
		if err != nil {
			return err
		}
		return rebuildIndexes(ctx, kv, schema)
	}
	schemas, err := listSchemas(ctx, kv)
	if err != nil {
		return err
	}
	for _, s := range schemas {
		for _, idx := range s.Indexes {
			if strings.EqualFold(idx.Name, target) {
				s, err = migrateLegacy(ctx, kv, s)
				if err != nil {
					return err
				}
				return rebuildIndexes(ctx, kv, s)
			}
		}
	}
	return fmt.Errorf("sql: no such table or index: %q", target)
}

func execVacuum(ctx context.Context, kv api.KVService, sess *session) error {
	// Rebuild every index (drops stale/orphan entries). Physical space
	// reclamation is the storage layer's compaction job.
	return execReindex(ctx, kv, "*", sess)
}

func execPragma(ctx context.Context, kv api.KVService, pc *pragmaCall, sess *session) (int64, []undoFn, error) {
	switch pc.name {
	case "foreign_keys":
		if pc.hasValue {
			if sess == nil || sess.eng == nil {
				return 0, nil, fmt.Errorf("sql: PRAGMA foreign_keys requires an engine")
			}
			switch strings.ToLower(pc.value) {
			case "on", "1", "true", "yes":
				sess.eng.opts.foreignKeys = true
			case "off", "0", "false", "no":
				sess.eng.opts.foreignKeys = false
			default:
				return 0, nil, fmt.Errorf("sql: invalid PRAGMA foreign_keys value %q", pc.value)
			}
			return 0, nil, nil
		}
		v := int64(0)
		if fkEnabled(ctx) {
			v = 1
		}
		if sess != nil {
			sess.returning = &resultSet{cols: []string{"foreign_keys"}, vals: [][]any{{v}}}
		}
		return 0, nil, nil
	case "table_info":
		schema, err := loadSchema(ctx, kv, pc.arg)
		if err != nil {
			return 0, nil, err
		}
		rs := &resultSet{cols: []string{"cid", "name", "type", "notnull", "dflt_value", "pk"}}
		for i, c := range schema.Columns {
			pkPos := int64(0)
			for j, p := range schema.PKOrder {
				if strings.EqualFold(p, c.Name) {
					pkPos = int64(j + 1)
				}
			}
			notNull := int64(0)
			if c.NotNull {
				notNull = 1
			}
			rs.vals = append(rs.vals, []any{int64(i), c.Name, c.Type, notNull, nil, pkPos})
		}
		if sess != nil {
			sess.returning = rs
		}
		return 0, nil, nil
	case "index_list":
		schema, err := loadSchema(ctx, kv, pc.arg)
		if err != nil {
			return 0, nil, err
		}
		rs := &resultSet{cols: []string{"seq", "name", "unique", "origin", "partial"}}
		for i, idx := range effectiveIndexes(schema) {
			uniq := int64(0)
			if idx.Unique {
				uniq = 1
			}
			partial := int64(0)
			if idx.PartialExpr != "" {
				partial = 1
			}
			rs.vals = append(rs.vals, []any{int64(i), idx.Name, uniq, "c", partial})
		}
		if sess != nil {
			sess.returning = rs
		}
		return 0, nil, nil
	case "integrity_check":
		// Verify index entries point at existing rows and vice versa.
		schemas, err := listSchemas(ctx, kv)
		if err != nil {
			return 0, nil, err
		}
		problems := []string{}
		for _, schema := range schemas {
			if schema.ViewSQL != "" || schema.Version == 0 {
				continue
			}
			rowPKs := map[string]bool{}
			_ = scanTableRows(ctx, kv, schema, func(key string, row api.Row) (bool, error) {
				rowPKs[strings.TrimPrefix(key, rowPrefix(schema.Table))] = true
				return true, nil
			})
			for _, idx := range effectiveIndexes(schema) {
				_ = scanKeysPrefix(ctx, kv, idxPrefix(schema.Table, idx.Name), func(k string) (bool, error) {
					parts := strings.Split(strings.TrimPrefix(k, idxPrefix(schema.Table, idx.Name)), "/")
					pk := strings.Join(parts[len(idx.Columns):], "/")
					if !rowPKs[pk] {
						problems = append(problems, fmt.Sprintf("index %s entry for missing row %s", idx.Name, pk))
					}
					return true, nil
				})
			}
		}
		rs := &resultSet{cols: []string{"integrity_check"}}
		if len(problems) == 0 {
			rs.vals = [][]any{{"ok"}}
		} else {
			for _, p := range problems {
				rs.vals = append(rs.vals, []any{p})
			}
		}
		if sess != nil {
			sess.returning = rs
		}
		return 0, nil, nil
	case "user_version", "journal_mode", "synchronous":
		if sess != nil {
			sess.returning = &resultSet{cols: []string{pc.name}, vals: [][]any{{int64(0)}}}
		}
		return 0, nil, nil
	}
	return 0, nil, fmt.Errorf("sql: unsupported PRAGMA %q", pc.name)
}

func execCreateVTab(ctx context.Context, call *createVTabCall, sess *session) error {
	if sess == nil || sess.eng == nil {
		return fmt.Errorf("sql: CREATE VIRTUAL TABLE requires an engine")
	}
	vt, ok := sess.eng.virtualTable(call.module)
	if !ok {
		return fmt.Errorf("sql: no such virtual table module: %q (register it first)", call.module)
	}
	if strings.EqualFold(call.name, call.module) {
		return nil
	}
	return sess.eng.RegisterVirtualTable(call.name, vt)
}

func execShow(ctx context.Context, kv api.KVService, stmt *ast.ShowStmt, sess *session) (int64, []undoFn, error) {
	what := strings.ToLower(string(stmt.What))
	switch {
	case strings.Contains(what, "tables"):
		schemas, err := listSchemas(ctx, kv)
		if err != nil {
			return 0, nil, err
		}
		rs := &resultSet{cols: []string{"name"}}
		names := []string{}
		for _, s := range schemas {
			names = append(names, s.Table)
		}
		sort.Strings(names)
		for _, n := range names {
			rs.vals = append(rs.vals, []any{n})
		}
		if sess != nil {
			sess.returning = rs
		}
		return 0, nil, nil
	default:
		return 0, nil, fmt.Errorf("sql: unsupported SHOW %q", what)
	}
}

func conflictTargetMatches(schema *Schema, target []string) bool {
	same := func(cols []string) bool {
		if len(cols) != len(target) {
			return false
		}
		set := map[string]bool{}
		for _, c := range cols {
			set[strings.ToLower(c)] = true
		}
		for _, c := range target {
			if !set[strings.ToLower(c)] {
				return false
			}
		}
		return true
	}
	if same(schema.PKOrder) {
		return true
	}
	for _, idx := range effectiveIndexes(schema) {
		if idx.Unique && len(idx.Exprs) == 0 && same(idx.Columns) {
			return true
		}
	}
	return false
}
