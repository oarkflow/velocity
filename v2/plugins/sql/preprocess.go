package sql

// Query preprocessing: the upstream parser silently drops a few
// constructs (COLLATE, ::cast, table-function arguments, ISNULL) and
// doesn't model others (INSERT OR IGNORE, ANALYZE, PRAGMA). Rather than
// inherit silent wrongness, this pass rewrites them into forms the
// parser+engine handle exactly, or errors loudly.
//
// It also rewrites positional ? placeholders to $N in textual order, so
// placeholders inside table-function arguments bind in the same sequence
// as everywhere else.

import (
	"fmt"
	"strconv"
	"strings"
)

type tableFuncCall struct {
	name    string
	argSQL  []string // each a scalar expression, ? already rewritten to $N
	alias   string
	columns []string
}

type preprocessed struct {
	sql           string
	tableFuncs    map[string]*tableFuncCall // placeholder table name -> call
	insertIgnore  bool
	insertReplace bool
	analyze       string // table name or "*" for all
	reindex       string
	vacuum        bool
	pragma        *pragmaCall
	createVTab    *createVTabCall
	partialWhere  string   // CREATE INDEX ... WHERE <expr> (parser drops it)
	indexExprs    []string // CREATE INDEX expression items, by position ("" = plain column)
	indexMethod   string   // CREATE INDEX ... USING <method>
}

type pragmaCall struct {
	name     string
	arg      string
	value    string
	hasValue bool
}

type createVTabCall struct {
	name   string
	module string
}

type sqlToken struct {
	text       string
	start, end int
	kind       byte // 'w' word, 's' string, 'q' quoted ident, 'n' number, 'y' symbol
}

func tokenizeSQL(sql string) []sqlToken {
	var toks []sqlToken
	i := 0
	for i < len(sql) {
		c := sql[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '-' && i+1 < len(sql) && sql[i+1] == '-':
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(sql) && sql[i+1] == '*':
			end := strings.Index(sql[i+2:], "*/")
			if end < 0 {
				i = len(sql)
			} else {
				i += 2 + end + 2
			}
		case c == '\'':
			j := i + 1
			for j < len(sql) {
				if sql[j] == '\'' {
					if j+1 < len(sql) && sql[j+1] == '\'' {
						j += 2
						continue
					}
					j++
					break
				}
				j++
			}
			toks = append(toks, sqlToken{sql[i:j], i, j, 's'})
			i = j
		case c == '"' || c == '`':
			j := i + 1
			for j < len(sql) && sql[j] != c {
				j++
			}
			if j < len(sql) {
				j++
			}
			toks = append(toks, sqlToken{sql[i:j], i, j, 'q'})
			i = j
		case c == '[':
			j := strings.IndexByte(sql[i:], ']')
			if j < 0 {
				j = len(sql) - i
			} else {
				j++
			}
			toks = append(toks, sqlToken{sql[i : i+j], i, i + j, 'q'})
			i += j
		case isWordStart(c):
			j := i
			for j < len(sql) && isWordChar(sql[j]) {
				j++
			}
			toks = append(toks, sqlToken{sql[i:j], i, j, 'w'})
			i = j
		case c >= '0' && c <= '9':
			j := i
			for j < len(sql) && (isWordChar(sql[j]) || sql[j] == '.') {
				j++
			}
			toks = append(toks, sqlToken{sql[i:j], i, j, 'n'})
			i = j
		default:
			// two-char symbols of interest
			if i+1 < len(sql) {
				two := sql[i : i+2]
				if two == "::" || two == "||" || two == "<=" || two == ">=" || two == "<>" || two == "!=" || two == "->" {
					toks = append(toks, sqlToken{two, i, i + 2, 'y'})
					i += 2
					continue
				}
			}
			toks = append(toks, sqlToken{sql[i : i+1], i, i + 1, 'y'})
			i++
		}
	}
	return toks
}

func isWordStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}
func isWordChar(c byte) bool {
	return isWordStart(c) || (c >= '0' && c <= '9') || c == '$'
}

func (t sqlToken) isWord(w string) bool {
	return t.kind == 'w' && strings.EqualFold(t.text, w)
}

type textEdit struct {
	start, end int
	repl       string
}

func applyEdits(sql string, edits []textEdit) string {
	// sort by start descending, skip overlaps (first wins)
	for i := 0; i < len(edits); i++ {
		for j := i + 1; j < len(edits); j++ {
			if edits[j].start > edits[i].start {
				edits[i], edits[j] = edits[j], edits[i]
			}
		}
	}
	out := sql
	lastStart := len(sql) + 1
	for _, e := range edits {
		if e.end > lastStart {
			continue
		}
		out = out[:e.start] + e.repl + out[e.end:]
		lastStart = e.start
	}
	return out
}

// primaryStart finds the token index where the primary expression ending
// at token idx (inclusive) begins: identifier chain, literal, or
// parenthesized / function-call expression.
func primaryStart(toks []sqlToken, idx int) int {
	if idx < 0 {
		return 0
	}
	t := toks[idx]
	if t.text == ")" {
		depth := 0
		for i := idx; i >= 0; i-- {
			if toks[i].text == ")" {
				depth++
			} else if toks[i].text == "(" {
				depth--
				if depth == 0 {
					// function call name before '('?
					if i > 0 && toks[i-1].kind == 'w' {
						return primaryStart(toks, i-1)
					}
					return i
				}
			}
		}
		return 0
	}
	// dotted chain: word (. word)*
	start := idx
	for start >= 2 && toks[start-1].text == "." && (toks[start-2].kind == 'w' || toks[start-2].kind == 'q') {
		start -= 2
	}
	return start
}

// isSpecial reports whole-statement forms handled by execStatement
// even though prep.sql is a placeholder SELECT.
func (p *preprocessed) isSpecial() bool {
	return p != nil && (p.analyze != "" || p.reindex != "" || p.vacuum || p.pragma != nil || p.createVTab != nil)
}

func preprocessQuery(query string) (*preprocessed, error) {
	return preprocessForEngine(nil, query)
}

func preprocessForEngine(eng *Engine, query string) (*preprocessed, error) {
	prep := &preprocessed{tableFuncs: map[string]*tableFuncCall{}}
	toks := tokenizeSQL(query)
	if len(toks) == 0 {
		return nil, fmt.Errorf("sql: empty statement")
	}
	// Whole-statement forms the parser doesn't model.
	if toks[0].isWord("analyze") {
		prep.analyze = "*"
		if len(toks) > 1 && toks[1].kind == 'w' {
			prep.analyze = toks[1].text
		}
		prep.sql = "SELECT 1"
		return prep, nil
	}
	if toks[0].isWord("reindex") {
		prep.reindex = "*"
		if len(toks) > 1 && toks[1].kind == 'w' {
			prep.reindex = toks[1].text
		}
		prep.sql = "SELECT 1"
		return prep, nil
	}
	if toks[0].isWord("vacuum") {
		prep.vacuum = true
		prep.sql = "SELECT 1"
		return prep, nil
	}
	if toks[0].isWord("pragma") {
		pc, err := parsePragma(query, toks)
		if err != nil {
			return nil, err
		}
		prep.pragma = pc
		prep.sql = "SELECT 1"
		return prep, nil
	}
	if toks[0].isWord("create") && len(toks) > 2 && toks[1].isWord("virtual") && toks[2].isWord("table") {
		// CREATE VIRTUAL TABLE [IF NOT EXISTS] name USING module(...)
		i := 3
		if i+2 < len(toks) && toks[i].isWord("if") {
			i += 3
		}
		if i+2 >= len(toks) || !toks[i+1].isWord("using") {
			return nil, fmt.Errorf("sql: malformed CREATE VIRTUAL TABLE")
		}
		prep.createVTab = &createVTabCall{name: toks[i].text, module: toks[i+2].text}
		prep.sql = "SELECT 1"
		return prep, nil
	}
	// CREATE [UNIQUE] INDEX: parser rejects expression columns and the
	// trailing partial-index WHERE; extract both here.
	if toks[0].isWord("create") {
		isIndex := false
		for _, t := range toks {
			if t.isWord("index") {
				isIndex = true
				break
			}
			if t.isWord("table") || t.isWord("view") {
				break
			}
		}
		if isIndex {
			sqlText := query
			// Partial WHERE at depth 0.
			depth := 0
			for _, t := range toks {
				if t.text == "(" {
					depth++
				} else if t.text == ")" {
					depth--
				}
				if depth == 0 && t.isWord("where") {
					prep.partialWhere = strings.TrimSpace(query[t.end:])
					sqlText = strings.TrimSpace(query[:t.start])
					break
				}
			}
			// USING <method> after the column list (parser rejects it).
			{
				toks2 := tokenizeSQL(sqlText)
				depth2 := 0
				for i, t := range toks2 {
					if t.text == "(" {
						depth2++
					} else if t.text == ")" {
						depth2--
					}
					if depth2 == 0 && t.isWord("using") && i+1 < len(toks2) {
						prep.indexMethod = strings.ToLower(toks2[i+1].text)
						sqlText = strings.TrimSpace(sqlText[:t.start] + sqlText[toks2[i+1].end:])
						break
					}
				}
			}
			// Expression items in the column list: ON t(<items>).
			if rewritten, exprs, ok := rewriteIndexExprs(sqlText); ok {
				prep.indexExprs = exprs
				prep.sql = rewritten
				return prep, nil
			}
			if prep.partialWhere != "" || prep.indexMethod != "" {
				prep.sql = sqlText
				return prep, nil
			}
		}
	}
	// EXPLAIN QUERY PLAN -> EXPLAIN
	var edits []textEdit
	if toks[0].isWord("explain") && len(toks) > 2 && toks[1].isWord("query") && toks[2].isWord("plan") {
		edits = append(edits, textEdit{toks[1].start, toks[2].end, ""})
	}
	// INSERT OR IGNORE/REPLACE/ABORT/FAIL/ROLLBACK
	if toks[0].isWord("insert") && len(toks) > 2 && toks[1].isWord("or") {
		switch {
		case toks[2].isWord("ignore"):
			prep.insertIgnore = true
			edits = append(edits, textEdit{toks[1].start, toks[2].end, ""})
		case toks[2].isWord("replace"):
			prep.insertReplace = true
			edits = append(edits, textEdit{toks[1].start, toks[2].end, ""})
		case toks[2].isWord("abort"), toks[2].isWord("fail"), toks[2].isWord("rollback"):
			// Statement atomicity already gives ABORT semantics; FAIL's
			// keep-prior-rows differs, so refuse it rather than approximate.
			if toks[2].isWord("fail") {
				return nil, fmt.Errorf("sql: INSERT OR FAIL is not supported (statements are atomic)")
			}
			edits = append(edits, textEdit{toks[1].start, toks[2].end, ""})
		default:
			return nil, fmt.Errorf("sql: unsupported INSERT OR %s", toks[2].text)
		}
	}
	// UPDATE ... FROM: parser silently drops it — refuse loudly.
	if toks[0].isWord("update") {
		depth := 0
		seenSet := false
		for _, t := range toks {
			if t.text == "(" {
				depth++
			} else if t.text == ")" {
				depth--
			}
			if depth == 0 && t.isWord("set") {
				seenSet = true
			}
			if depth == 0 && seenSet && t.isWord("from") {
				return nil, fmt.Errorf("sql: UPDATE ... FROM is not supported; use a correlated subquery or JOIN-shaped WHERE")
			}
		}
	}
	// Empty IN list: parser rejects IN (); SQLite semantics are
	// IN () = false, NOT IN () = true — rewrite to empty subquery.
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].isWord("in") && toks[i+1].text == "(" && toks[i+2].text == ")" {
			edits = append(edits, textEdit{toks[i+1].start, toks[i+2].end, "(SELECT NULL WHERE 1=0)"})
		}
	}
	// Placeholder numbering: ? -> $N in textual order (also inside
	// table-function args, which are extracted below from edited text).
	qCount := 0
	placeholderEdits := map[int]string{} // token index -> replacement
	for i, t := range toks {
		if t.text == "?" {
			qCount++
			placeholderEdits[i] = "$" + strconv.Itoa(qCount)
		}
	}
	// Table functions in FROM/JOIN position: name '(' ... ')' where name
	// is a registered table function (or generate_series).
	tfIndex := 0
	consumed := map[int]bool{}
	for i := 0; i < len(toks); i++ {
		if consumed[i] {
			continue
		}
		t := toks[i]
		if t.kind != 'w' || i+1 >= len(toks) || toks[i+1].text != "(" {
			continue
		}
		// must follow FROM/JOIN/comma at any depth, and not be a known
		// scalar/aggregate function position (preceded by SELECT etc.)
		prevOK := false
		if i > 0 {
			p := toks[i-1]
			if p.isWord("from") || p.isWord("join") || p.text == "," {
				prevOK = true
			}
		}
		if !prevOK {
			continue
		}
		isTF := strings.EqualFold(t.text, "generate_series")
		if eng != nil {
			if _, ok := eng.tableFunc(t.text); ok {
				isTF = true
			}
		}
		if !isTF {
			continue
		}
		// find matching ')'
		depth := 0
		end := -1
		for j := i + 1; j < len(toks); j++ {
			if toks[j].text == "(" {
				depth++
			} else if toks[j].text == ")" {
				depth--
				if depth == 0 {
					end = j
					break
				}
			}
		}
		if end < 0 {
			return nil, fmt.Errorf("sql: unbalanced parentheses in table function %s", t.text)
		}
		// split args at top-level commas, applying placeholder rewrites
		var argSQL []string
		argStart := i + 2
		d := 0
		flush := func(upto int) {
			if upto <= argStart {
				return
			}
			text := query[toks[argStart].start:toks[upto-1].end]
			// apply ?->$N inside this span
			var sub []textEdit
			for k := argStart; k < upto; k++ {
				if repl, ok := placeholderEdits[k]; ok {
					sub = append(sub, textEdit{toks[k].start - toks[argStart].start, toks[k].end - toks[argStart].start, repl})
					delete(placeholderEdits, k)
				}
			}
			argSQL = append(argSQL, applyEdits(text, sub))
		}
		for j := argStart; j < end; j++ {
			if toks[j].text == "(" {
				d++
			} else if toks[j].text == ")" {
				d--
			} else if toks[j].text == "," && d == 0 {
				flush(j)
				argStart = j + 1
			}
		}
		flush(end)
		// optional [AS] alias [(col,...)]
		alias := ""
		var columns []string
		spanEnd := toks[end].end
		j := end + 1
		if j < len(toks) && toks[j].isWord("as") {
			j++
		}
		if j < len(toks) && (toks[j].kind == 'w' || toks[j].kind == 'q') && !isClauseKeyword(toks[j].text) {
			alias = strings.Trim(toks[j].text, "\"`[]")
			spanEnd = toks[j].end
			j++
			if j < len(toks) && toks[j].text == "(" {
				depth = 0
				for k := j; k < len(toks); k++ {
					if toks[k].text == "(" {
						depth++
					} else if toks[k].text == ")" {
						depth--
						if depth == 0 {
							for m := j + 1; m < k; m++ {
								if toks[m].kind == 'w' || toks[m].kind == 'q' {
									columns = append(columns, strings.Trim(toks[m].text, "\"`[]"))
								}
							}
							spanEnd = toks[k].end
							j = k + 1
							break
						}
					}
				}
			}
		}
		placeholder := fmt.Sprintf("__velocity_tf_%d", tfIndex)
		tfIndex++
		prep.tableFuncs[placeholder] = &tableFuncCall{name: t.text, argSQL: argSQL, alias: alias, columns: columns}
		repl := placeholder
		if alias != "" {
			repl += " AS " + alias
		}
		edits = append(edits, textEdit{t.start, spanEnd, repl})
		for k := i; k < j && k < len(toks); k++ {
			consumed[k] = true
		}
		i = j - 1
	}
	for idx, repl := range placeholderEdits {
		if consumed[idx] {
			continue
		}
		edits = append(edits, textEdit{toks[idx].start, toks[idx].end, repl})
	}
	// COLLATE / :: / ISNULL / NOTNULL rewrites
	for i, t := range toks {
		if consumed[i] {
			continue
		}
		switch {
		case t.isWord("collate"):
			if i == 0 || i+1 >= len(toks) {
				return nil, fmt.Errorf("sql: malformed COLLATE")
			}
			nameTok := toks[i+1]
			name := strings.Trim(nameTok.text, "\"`[]")
			start := primaryStart(toks, i-1)
			primary := query[toks[start].start:toks[i-1].end]
			// primary may contain ? placeholders already edited; apply
			// placeholder edits within span manually
			primary = rewritePlaceholdersInSpan(query, toks, start, i-1, placeholderEdits)
			edits = append(edits, textEdit{toks[start].start, nameTok.end,
				"__velocity_collate(" + primary + ", '" + strings.ReplaceAll(name, "'", "''") + "')"})
			// remove placeholder edits inside span (now duplicated)
			for k := start; k < i; k++ {
				delete(placeholderEdits, k)
			}
		case t.text == "::":
			if i == 0 || i+1 >= len(toks) {
				return nil, fmt.Errorf("sql: malformed :: cast")
			}
			// type: word [ (n[,n]) ] [ [] ]
			j := i + 1
			if toks[j].kind != 'w' {
				return nil, fmt.Errorf("sql: malformed :: cast type")
			}
			typeText := toks[j].text
			end := toks[j].end
			j++
			// multi-word types
			if j < len(toks) && (toks[j].isWord("precision") || toks[j].isWord("varying")) {
				typeText += " " + toks[j].text
				end = toks[j].end
				j++
			}
			if j < len(toks) && toks[j].text == "(" {
				depth := 0
				for k := j; k < len(toks); k++ {
					if toks[k].text == "(" {
						depth++
					} else if toks[k].text == ")" {
						depth--
						if depth == 0 {
							typeText += query[toks[j].start:toks[k].end]
							end = toks[k].end
							break
						}
					}
				}
			}
			start := primaryStart(toks, i-1)
			primary := rewritePlaceholdersInSpan(query, toks, start, i-1, placeholderEdits)
			edits = append(edits, textEdit{toks[start].start, end,
				"CAST(" + primary + " AS " + typeText + ")"})
			for k := start; k < i; k++ {
				delete(placeholderEdits, k)
			}
		case t.isWord("isnull"):
			edits = append(edits, textEdit{t.start, t.end, "IS NULL"})
		case t.isWord("notnull"):
			edits = append(edits, textEdit{t.start, t.end, "IS NOT NULL"})
		}
	}
	// Re-apply placeholder edits not consumed by collate/cast spans:
	// they were already appended above; overlapping edits are skipped by
	// applyEdits (larger span starts earlier or equal... ensure collate
	// edit wins by ordering: applyEdits sorts by start desc; a placeholder
	// inside the span has larger start and would apply first, then the
	// span edit would be skipped as overlapping. So rebuild: drop
	// placeholder edits whose span lies inside another edit.
	var filtered []textEdit
	for _, e := range edits {
		inside := false
		for _, other := range edits {
			if other.start <= e.start && e.end <= other.end && (other.end-other.start) > (e.end-e.start) {
				inside = true
				break
			}
		}
		if !inside {
			filtered = append(filtered, e)
		}
	}
	prep.sql = applyEdits(query, filtered)
	return prep, nil
}

func rewritePlaceholdersInSpan(query string, toks []sqlToken, start, end int, placeholderEdits map[int]string) string {
	text := query[toks[start].start:toks[end].end]
	var sub []textEdit
	for k := start; k <= end; k++ {
		if repl, ok := placeholderEdits[k]; ok {
			sub = append(sub, textEdit{toks[k].start - toks[start].start, toks[k].end - toks[start].start, repl})
		}
	}
	return applyEdits(text, sub)
}

func isClauseKeyword(w string) bool {
	switch strings.ToLower(w) {
	case "where", "group", "order", "limit", "join", "inner", "left", "right", "full", "cross",
		"on", "using", "union", "intersect", "except", "having", "window", "offset", "returning":
		return true
	}
	return false
}

func parsePragma(query string, toks []sqlToken) (*pragmaCall, error) {
	if len(toks) < 2 {
		return nil, fmt.Errorf("sql: malformed PRAGMA")
	}
	pc := &pragmaCall{name: strings.ToLower(toks[1].text)}
	rest := toks[2:]
	// forms: PRAGMA name(arg) | PRAGMA name = value | PRAGMA name(value)
	if len(rest) >= 3 && rest[0].text == "(" && rest[len(rest)-1].text == ")" {
		pc.arg = strings.Trim(query[rest[1].start:rest[len(rest)-2].end], "'\"` ")
	} else if len(rest) >= 2 && rest[0].text == "=" {
		pc.value = strings.Trim(query[rest[1].start:rest[len(rest)-1].end], "'\"` ")
		pc.hasValue = true
	} else if len(rest) == 1 {
		pc.arg = strings.Trim(rest[0].text, "'\"` ")
	}
	switch pc.name {
	case "foreign_keys", "table_info", "index_list", "index_info", "integrity_check", "user_version", "journal_mode", "synchronous":
		return pc, nil
	}
	return nil, fmt.Errorf("sql: unsupported PRAGMA %q", pc.name)
}

// rewriteIndexExprs replaces non-identifier items in a CREATE INDEX
// column list with synthetic identifiers __velocity_expr_<i>, returning
// the raw expression text per position.
func rewriteIndexExprs(sqlText string) (string, []string, bool) {
	toks := tokenizeSQL(sqlText)
	// Find ON <table> '('
	open := -1
	for i, t := range toks {
		if t.isWord("on") && i+2 < len(toks) && toks[i+2].text == "(" {
			open = i + 2
			break
		}
	}
	if open < 0 {
		return "", nil, false
	}
	depth := 0
	closeIdx := -1
	var items [][2]int // token index ranges
	start := open + 1
	for i := open; i < len(toks); i++ {
		if toks[i].text == "(" {
			depth++
		} else if toks[i].text == ")" {
			depth--
			if depth == 0 {
				closeIdx = i
				items = append(items, [2]int{start, i})
				break
			}
		} else if toks[i].text == "," && depth == 1 {
			items = append(items, [2]int{start, i})
			start = i + 1
		}
	}
	if closeIdx < 0 {
		return "", nil, false
	}
	exprs := make([]string, len(items))
	changed := false
	var parts []string
	for i, it := range items {
		raw := strings.TrimSpace(sqlText[toks[it[0]].start:toks[it[1]-1].end])
		// Plain identifier with optional ASC/DESC stays.
		words := strings.Fields(raw)
		plainIdent := len(words) >= 1 && isPlainIdent(words[0])
		if plainIdent && (len(words) == 1 || (len(words) == 2 && (strings.EqualFold(words[1], "asc") || strings.EqualFold(words[1], "desc")))) {
			parts = append(parts, raw)
			continue
		}
		exprs[i] = raw
		parts = append(parts, "__velocity_expr_"+strconv.Itoa(i))
		changed = true
	}
	if !changed {
		return "", nil, false
	}
	rewritten := sqlText[:toks[open].end] + strings.Join(parts, ", ") + sqlText[toks[closeIdx].start:]
	return rewritten, exprs, true
}

func isPlainIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}
