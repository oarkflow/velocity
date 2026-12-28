package sql

import (
	"context"
	"fmt"
	"strings"

	"github.com/oarkflow/sqlparser/ast"

	"github.com/oarkflow/velocity/v2/api"
)

// explainStatement produces plan lines without executing.
func explainStatement(ctx context.Context, kv api.KVService, stmt ast.Statement) ([]string, error) {
	sess := sessFrom(ctx)
	switch s := stmt.(type) {
	case *ast.SelectStmt:
		return explainSelect(ctx, kv, s, sess)
	case *ast.InsertStmt:
		return []string{fmt.Sprintf("INSERT INTO %s", qualifiedName(s.Table))}, nil
	case *ast.UpdateStmt:
		table := ""
		if len(s.Tables) == 1 {
			if simple, ok := s.Tables[0].(*ast.SimpleTable); ok {
				table = qualifiedName(simple.Name)
			}
		}
		lines := []string{fmt.Sprintf("UPDATE %s", table)}
		if schema, err := loadSchema(ctx, kv, table); err == nil {
			lines = append(lines, accessPath(ctx, schema, s.Where, sess))
		}
		return lines, nil
	case *ast.DeleteStmt:
		table := deleteTableName(s)
		lines := []string{fmt.Sprintf("DELETE FROM %s", table)}
		if schema, err := loadSchema(ctx, kv, table); err == nil {
			lines = append(lines, accessPath(ctx, schema, s.Where, sess))
		}
		return lines, nil
	case *ast.CreateTableStmt:
		return []string{fmt.Sprintf("CREATE TABLE %s", qualifiedName(s.Table))}, nil
	case *ast.CreateIndexStmt:
		return []string{fmt.Sprintf("CREATE INDEX %s ON %s", s.Name.Unquoted, qualifiedName(s.Table))}, nil
	default:
		return []string{fmt.Sprintf("%T", stmt)}, nil
	}
}

func accessPath(ctx context.Context, schema *Schema, where ast.Expr, sess *session) string {
	b := &binder{sess: sess, scope: tableScope(schema, schema.Table)}
	if where != nil {
		if _, ok := pkEqualityValue(ctx, where, schema, b); ok {
			return fmt.Sprintf("  PK LOOKUP %s", schema.Table)
		}
		if plan := planIndex(ctx, where, schema, b); plan != nil {
			return "  INDEX " + plan.describe(schema.Table)
		}
	}
	stats := ""
	if schema.RowCount > 0 {
		stats = fmt.Sprintf(" rows=%d (ANALYZE)", schema.RowCount)
	}
	return fmt.Sprintf("  SCAN %s%s", schema.Table, stats)
}

func explainSelect(ctx context.Context, kv api.KVService, stmt *ast.SelectStmt, sess *session) ([]string, error) {
	var lines []string
	if stmt.With != nil {
		for _, cte := range stmt.With.CTEs {
			lines = append(lines, fmt.Sprintf("CTE %s", cte.Name.Unquoted))
		}
	}
	if len(stmt.From) == 0 {
		lines = append(lines, "SELECT (no FROM)")
	}
	for _, ref := range stmt.From {
		lines = append(lines, explainFrom(ctx, kv, ref, stmt.Where, sess)...)
	}
	if stmt.Where != nil {
		lines = append(lines, "  FILTER WHERE")
	}
	if len(stmt.GroupBy) > 0 {
		lines = append(lines, "  GROUP BY")
	}
	if stmt.Having != nil {
		lines = append(lines, "  HAVING")
	}
	if stmt.Distinct {
		lines = append(lines, "  DISTINCT")
	}
	if len(stmt.OrderBy) > 0 {
		lines = append(lines, "  SORT")
	}
	if stmt.Limit != nil {
		lines = append(lines, "  LIMIT")
	}
	if stmt.SetOp != nil {
		op := map[ast.SetOp]string{ast.Union: "UNION", ast.Intersect: "INTERSECT", ast.Except: "EXCEPT"}[stmt.SetOp.Op]
		if stmt.SetOp.All {
			op += " ALL"
		}
		lines = append(lines, op)
		right, err := explainSelect(ctx, kv, stmt.SetOp.Right, sess)
		if err != nil {
			return nil, err
		}
		lines = append(lines, right...)
	}
	return lines, nil
}

func explainFrom(ctx context.Context, kv api.KVService, ref ast.TableRef, where ast.Expr, sess *session) []string {
	switch t := ref.(type) {
	case *ast.SimpleTable:
		name := qualifiedName(t.Name)
		if sess != nil {
			if _, ok := sess.ctes[strings.ToLower(name)]; ok {
				return []string{fmt.Sprintf("  CTE SCAN %s", name)}
			}
			if sess.prep != nil {
				if call, ok := sess.prep.tableFuncs[name]; ok {
					return []string{fmt.Sprintf("  TABLE FUNCTION %s", call.name)}
				}
			}
			if sess.eng != nil {
				if _, ok := sess.eng.virtualTable(name); ok {
					return []string{fmt.Sprintf("  VIRTUAL TABLE SCAN %s", name)}
				}
			}
		}
		schema, err := loadSchema(ctx, kv, name)
		if err != nil {
			return []string{fmt.Sprintf("  SCAN %s (missing: %v)", name, err)}
		}
		if schema.ViewSQL != "" {
			return []string{fmt.Sprintf("  VIEW %s", name)}
		}
		return []string{accessPath(ctx, schema, where, sess)}
	case *ast.JoinTable:
		kind := map[ast.JoinKind]string{
			ast.InnerJoin: "INNER JOIN", ast.LeftJoin: "LEFT JOIN", ast.RightJoin: "RIGHT JOIN",
			ast.FullJoin: "FULL JOIN", ast.CrossJoin: "CROSS JOIN", ast.NaturalJoin: "NATURAL JOIN",
		}[t.Kind]
		lines := explainFrom(ctx, kv, t.Left, nil, sess)
		lines = append(lines, "  "+kind)
		lines = append(lines, explainFrom(ctx, kv, t.Right, nil, sess)...)
		return lines
	case *ast.SubqueryTable:
		return []string{"  SUBQUERY"}
	case *ast.ValuesTable:
		return []string{"  VALUES"}
	}
	return []string{fmt.Sprintf("  %T", ref)}
}

func deleteTableName(s *ast.DeleteStmt) string {
	if len(s.Tables) == 1 {
		return qualifiedName(s.Tables[0])
	}
	if len(s.From) == 1 {
		if simple, ok := s.From[0].(*ast.SimpleTable); ok {
			return qualifiedName(simple.Name)
		}
	}
	return ""
}

// validateStatement is Prepare-time validation: tables exist, columns
// resolve, functions exist. Best-effort for DDL.
func validateStatement(ctx context.Context, kv api.KVService, stmt ast.Statement) error {
	sess := sessFrom(ctx)
	switch s := stmt.(type) {
	case *ast.SelectStmt:
		return validateSelect(ctx, kv, s, sess)
	case *ast.InsertStmt:
		schema, err := loadSchema(ctx, kv, qualifiedName(s.Table))
		if err != nil {
			return err
		}
		for _, c := range s.Columns {
			if !schema.hasColumn(c.Unquoted) {
				return fmt.Errorf("sql: table %q has no column %q", schema.Table, c.Unquoted)
			}
		}
		if s.Select != nil {
			return validateSelect(ctx, kv, s.Select, sess)
		}
		return nil
	case *ast.UpdateStmt:
		if len(s.Tables) != 1 {
			return fmt.Errorf("sql: UPDATE supports exactly one table")
		}
		simple, ok := s.Tables[0].(*ast.SimpleTable)
		if !ok {
			return fmt.Errorf("sql: UPDATE target must be a simple table")
		}
		schema, err := loadSchema(ctx, kv, qualifiedName(simple.Name))
		if err != nil {
			return err
		}
		for _, a := range s.Set {
			if !schema.hasColumn(a.Column.Unquoted) {
				return fmt.Errorf("sql: table %q has no column %q", schema.Table, a.Column.Unquoted)
			}
		}
		b := &binder{sess: sess, scope: tableScope(schema, schema.Table)}
		if s.Where != nil {
			return validateExprColumns(ctx, s.Where, b, false)
		}
		return nil
	case *ast.DeleteStmt:
		table := deleteTableName(s)
		schema, err := loadSchema(ctx, kv, table)
		if err != nil {
			return err
		}
		b := &binder{sess: sess, scope: tableScope(schema, schema.Table)}
		if s.Where != nil {
			return validateExprColumns(ctx, s.Where, b, false)
		}
		return nil
	}
	return nil
}

func validateSelect(ctx context.Context, kv api.KVService, stmt *ast.SelectStmt, sess *session) error {
	if stmt.With != nil {
		// Define CTE scopes by evaluating column names only: run the CTE
		// query validation, then register a placeholder scope via a
		// zero-row materialization is wrong (side effects none, but cost).
		// Instead: validate each CTE select, and temporarily register its
		// output columns derived from projection.
		if sess == nil {
			return fmt.Errorf("sql: CTE requires an engine session")
		}
		var added []string
		defer func() {
			for _, n := range added {
				delete(sess.ctes, n)
			}
		}()
		for _, cte := range stmt.With.CTEs {
			if err := validateSelect(ctx, kv, cte.Subq, sess); err != nil {
				return err
			}
			cols, err := selectOutputCols(ctx, kv, cte.Subq, sess)
			if err != nil {
				return err
			}
			if len(cte.Columns) > 0 {
				cols = make([]string, len(cte.Columns))
				for i, c := range cte.Columns {
					cols[i] = c.Unquoted
				}
			}
			name := strings.ToLower(cte.Name.Unquoted)
			sess.ctes[name] = &cteSource{cols: cols}
			added = append(added, name)
		}
	}
	sc, err := scopeOfFrom(ctx, kv, stmt.From, sess)
	if err != nil {
		return err
	}
	aliases := map[string]ast.Expr{}
	for _, c := range stmt.Columns {
		if c.Alias != nil && !c.Star {
			aliases[strings.ToLower(c.Alias.Unquoted)] = c.Expr
		}
	}
	b := &binder{sess: sess, scope: sc, aliases: aliases}
	grouped := len(stmt.GroupBy) > 0 || stmt.Having != nil
	for _, c := range stmt.Columns {
		if !c.Star && exprContainsAggregate(c.Expr, sessEng(sess)) {
			grouped = true
		}
	}
	if stmt.Where != nil {
		if err := validateExprColumns(ctx, stmt.Where, b, false); err != nil {
			return err
		}
	}
	for _, c := range stmt.Columns {
		if c.Star {
			continue
		}
		if err := validateExprColumns(ctx, c.Expr, b, grouped); err != nil {
			return err
		}
	}
	if stmt.SetOp != nil {
		return validateSelect(ctx, kv, stmt.SetOp.Right, sess)
	}
	return nil
}

func selectOutputCols(ctx context.Context, kv api.KVService, stmt *ast.SelectStmt, sess *session) ([]string, error) {
	sc, err := scopeOfFrom(ctx, kv, stmt.From, sess)
	if err != nil {
		return nil, err
	}
	return projectionCols(stmt, sc)
}

// scopeOfFrom builds scope without scanning rows.
func scopeOfFrom(ctx context.Context, kv api.KVService, from []ast.TableRef, sess *session) (*scope, error) {
	if len(from) == 0 {
		return &scope{}, nil
	}
	sc := &scope{}
	for _, ref := range from {
		s, err := scopeOfRef(ctx, kv, ref, sess)
		if err != nil {
			return nil, err
		}
		sc = mergeScopes(sc, s)
	}
	return sc, nil
}

func scopeOfRef(ctx context.Context, kv api.KVService, ref ast.TableRef, sess *session) (*scope, error) {
	switch t := ref.(type) {
	case *ast.SimpleTable:
		name := qualifiedName(t.Name)
		alias := name
		if t.Alias != nil {
			alias = t.Alias.Unquoted
		}
		if sess != nil {
			if cte, ok := sess.ctes[strings.ToLower(name)]; ok {
				cols := make([]api.SQLColumnDef, len(cte.cols))
				for i, c := range cte.cols {
					cols[i] = api.SQLColumnDef{Name: c}
				}
				return scopeFromCols(alias, cols), nil
			}
			if sess.prep != nil {
				if call, ok := sess.prep.tableFuncs[name]; ok {
					cols := call.columns
					if len(cols) == 0 {
						cols = []string{call.name}
					}
					defs := make([]api.SQLColumnDef, len(cols))
					for i, c := range cols {
						defs[i] = api.SQLColumnDef{Name: c}
					}
					return scopeFromCols(alias, defs), nil
				}
			}
			if sess.eng != nil {
				if vt, ok := sess.eng.virtualTable(name); ok {
					return scopeFromCols(alias, vt.Columns()), nil
				}
			}
		}
		schema, err := loadSchema(ctx, kv, name)
		if err != nil {
			return nil, err
		}
		if schema.ViewSQL != "" {
			p, stmt, err := checkoutParser(schema.ViewSQL)
			if err != nil {
				return nil, err
			}
			defer releaseParser(p)
			sel := stmt.(*ast.SelectStmt)
			cols, err := selectOutputCols(ctx, kv, sel, sess)
			if err != nil {
				return nil, err
			}
			defs := make([]api.SQLColumnDef, len(cols))
			for i, c := range cols {
				defs[i] = api.SQLColumnDef{Name: c}
			}
			return scopeFromCols(alias, defs), nil
		}
		return tableScope(schema, alias), nil
	case *ast.JoinTable:
		left, err := scopeOfRef(ctx, kv, t.Left, sess)
		if err != nil {
			return nil, err
		}
		right, err := scopeOfRef(ctx, kv, t.Right, sess)
		if err != nil {
			return nil, err
		}
		return mergeScopes(left, right), nil
	case *ast.SubqueryTable:
		cols, err := selectOutputCols(ctx, kv, t.Subq, sess)
		if err != nil {
			return nil, err
		}
		alias := ""
		if t.Alias != nil {
			alias = t.Alias.Unquoted
		}
		if len(t.Columns) > 0 {
			cols = make([]string, len(t.Columns))
			for i, c := range t.Columns {
				cols[i] = c.Unquoted
			}
		}
		defs := make([]api.SQLColumnDef, len(cols))
		for i, c := range cols {
			defs[i] = api.SQLColumnDef{Name: c}
		}
		return scopeFromCols(alias, defs), nil
	case *ast.ValuesTable:
		alias := ""
		if t.Alias != nil {
			alias = t.Alias.Unquoted
		}
		width := 0
		if len(t.Rows) > 0 {
			width = len(t.Rows[0])
		}
		cols := make([]string, width)
		for i := range cols {
			cols[i] = fmt.Sprintf("column%d", i+1)
		}
		if len(t.Columns) > 0 {
			for i, c := range t.Columns {
				if i < len(cols) {
					cols[i] = c.Unquoted
				}
			}
		}
		defs := make([]api.SQLColumnDef, len(cols))
		for i, c := range cols {
			defs[i] = api.SQLColumnDef{Name: c}
		}
		return scopeFromCols(alias, defs), nil
	}
	return nil, fmt.Errorf("sql: unsupported FROM element %T", ref)
}
