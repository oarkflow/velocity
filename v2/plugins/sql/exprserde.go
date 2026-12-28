package sql

// Expression serialization for persisted schema artifacts (DEFAULT,
// CHECK, GENERATED, partial-index WHERE, expression indexes). The parser
// AST is arena-allocated and not JSON-marshalable, so expressions are
// stored as a small tagged JSON tree and rebuilt into AST nodes on use.

import (
	"encoding/json"
	"fmt"

	"github.com/oarkflow/sqlparser/ast"
	"github.com/oarkflow/sqlparser/lexer"
)

type exprNode struct {
	Kind  string      `json:"k"`
	Op    int         `json:"op,omitempty"`
	Raw   string      `json:"raw,omitempty"`
	Parts []string    `json:"parts,omitempty"`
	Not   bool        `json:"not,omitempty"`
	Star  bool        `json:"star,omitempty"`
	Kids  []*exprNode `json:"kids,omitempty"`
	Type  string      `json:"type,omitempty"`
}

func serializeExpr(e ast.Expr) (string, error) {
	if e == nil {
		return "", nil
	}
	n, err := exprToNode(e)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(n)
	return string(b), err
}

func deserializeExpr(s string) (ast.Expr, error) {
	if s == "" {
		return nil, nil
	}
	var n exprNode
	if err := json.Unmarshal([]byte(s), &n); err != nil {
		return nil, fmt.Errorf("sql: corrupt stored expression: %w", err)
	}
	return nodeToExpr(&n)
}

func exprToNode(e ast.Expr) (*exprNode, error) {
	switch t := e.(type) {
	case *ast.Ident:
		return &exprNode{Kind: "ident", Parts: []string{t.Unquoted}}, nil
	case *ast.QualifiedIdent:
		parts := make([]string, len(t.Parts))
		for i, p := range t.Parts {
			parts[i] = p.Unquoted
		}
		return &exprNode{Kind: "ident", Parts: parts}, nil
	case *ast.Literal:
		return &exprNode{Kind: "lit", Op: int(t.Kind), Raw: string(t.Raw)}, nil
	case *ast.NullLit:
		return &exprNode{Kind: "null"}, nil
	case *ast.BinaryExpr:
		l, err := exprToNode(t.Left)
		if err != nil {
			return nil, err
		}
		r, err := exprToNode(t.Right)
		if err != nil {
			return nil, err
		}
		return &exprNode{Kind: "bin", Op: int(t.Op), Kids: []*exprNode{l, r}}, nil
	case *ast.UnaryExpr:
		k, err := exprToNode(t.Expr)
		if err != nil {
			return nil, err
		}
		return &exprNode{Kind: "un", Op: int(t.Op), Kids: []*exprNode{k}}, nil
	case *ast.IsNullExpr:
		k, err := exprToNode(t.Expr)
		if err != nil {
			return nil, err
		}
		return &exprNode{Kind: "isnull", Not: t.Not, Kids: []*exprNode{k}}, nil
	case *ast.LikeExpr:
		kids, err := exprsToNodes(t.Expr, t.Pattern, t.Escape)
		if err != nil {
			return nil, err
		}
		return &exprNode{Kind: "like", Not: t.Not, Kids: kids}, nil
	case *ast.BetweenExpr:
		kids, err := exprsToNodes(t.Expr, t.Lo, t.Hi)
		if err != nil {
			return nil, err
		}
		return &exprNode{Kind: "between", Not: t.Not, Kids: kids}, nil
	case *ast.InExpr:
		if t.Subq != nil {
			return nil, fmt.Errorf("sql: subqueries are not allowed in this expression")
		}
		kids := make([]*exprNode, 0, len(t.List)+1)
		head, err := exprToNode(t.Expr)
		if err != nil {
			return nil, err
		}
		kids = append(kids, head)
		for _, item := range t.List {
			n, err := exprToNode(item)
			if err != nil {
				return nil, err
			}
			kids = append(kids, n)
		}
		return &exprNode{Kind: "in", Not: t.Not, Kids: kids}, nil
	case *ast.FuncCall:
		if t.Over != nil || t.Filter != nil {
			return nil, fmt.Errorf("sql: window/FILTER functions are not allowed in this expression")
		}
		kids := make([]*exprNode, 0, len(t.Args))
		for _, a := range t.Args {
			n, err := exprToNode(a)
			if err != nil {
				return nil, err
			}
			kids = append(kids, n)
		}
		return &exprNode{Kind: "func", Raw: qualifiedName(t.Name), Star: t.Star, Not: t.Distinct, Kids: kids}, nil
	case *ast.CaseExpr:
		// kids: [operand?, cond1, result1, cond2, result2, ..., else?]
		// Raw flags presence: "o" operand, "e" else.
		var kids []*exprNode
		raw := ""
		if t.Operand != nil {
			raw += "o"
			n, err := exprToNode(t.Operand)
			if err != nil {
				return nil, err
			}
			kids = append(kids, n)
		}
		for _, w := range t.Whens {
			c, err := exprToNode(w.Cond)
			if err != nil {
				return nil, err
			}
			r, err := exprToNode(w.Result)
			if err != nil {
				return nil, err
			}
			kids = append(kids, c, r)
		}
		if t.Else != nil {
			raw += "e"
			n, err := exprToNode(t.Else)
			if err != nil {
				return nil, err
			}
			kids = append(kids, n)
		}
		return &exprNode{Kind: "case", Raw: raw, Kids: kids}, nil
	case *ast.CastExpr:
		k, err := exprToNode(t.Expr)
		if err != nil {
			return nil, err
		}
		typeName := ""
		if t.Type != nil {
			typeName = string(t.Type.Name)
		}
		return &exprNode{Kind: "cast", Type: typeName, Kids: []*exprNode{k}}, nil
	case *ast.Param:
		return nil, fmt.Errorf("sql: placeholders are not allowed in this expression")
	default:
		return nil, fmt.Errorf("sql: expression %T cannot be stored in schema", e)
	}
}

func exprsToNodes(exprs ...ast.Expr) ([]*exprNode, error) {
	out := make([]*exprNode, len(exprs))
	for i, e := range exprs {
		if e == nil {
			out[i] = &exprNode{Kind: "null"}
			continue
		}
		n, err := exprToNode(e)
		if err != nil {
			return nil, err
		}
		out[i] = n
	}
	return out, nil
}

func nodeToExpr(n *exprNode) (ast.Expr, error) {
	kid := func(i int) (ast.Expr, error) {
		if i >= len(n.Kids) {
			return nil, fmt.Errorf("sql: corrupt stored expression")
		}
		return nodeToExpr(n.Kids[i])
	}
	switch n.Kind {
	case "ident":
		if len(n.Parts) == 1 {
			return &ast.Ident{Unquoted: n.Parts[0]}, nil
		}
		qi := &ast.QualifiedIdent{}
		for _, p := range n.Parts {
			qi.Parts = append(qi.Parts, &ast.Ident{Unquoted: p})
		}
		return qi, nil
	case "lit":
		return &ast.Literal{Raw: []byte(n.Raw), Kind: lexer.TokenType(n.Op)}, nil
	case "null":
		return &ast.NullLit{}, nil
	case "bin":
		l, err := kid(0)
		if err != nil {
			return nil, err
		}
		r, err := kid(1)
		if err != nil {
			return nil, err
		}
		return &ast.BinaryExpr{Left: l, Right: r, Op: lexer.TokenType(n.Op)}, nil
	case "un":
		k, err := kid(0)
		if err != nil {
			return nil, err
		}
		return &ast.UnaryExpr{Expr: k, Op: lexer.TokenType(n.Op)}, nil
	case "isnull":
		k, err := kid(0)
		if err != nil {
			return nil, err
		}
		return &ast.IsNullExpr{Expr: k, Not: n.Not}, nil
	case "like":
		a, err := kid(0)
		if err != nil {
			return nil, err
		}
		b, err := kid(1)
		if err != nil {
			return nil, err
		}
		var esc ast.Expr
		if len(n.Kids) > 2 {
			if _, isNull := mustExpr(n.Kids[2]).(*ast.NullLit); !isNull {
				esc, err = kid(2)
				if err != nil {
					return nil, err
				}
			}
		}
		return &ast.LikeExpr{Expr: a, Pattern: b, Escape: esc, Not: n.Not}, nil
	case "between":
		a, err := kid(0)
		if err != nil {
			return nil, err
		}
		lo, err := kid(1)
		if err != nil {
			return nil, err
		}
		hi, err := kid(2)
		if err != nil {
			return nil, err
		}
		return &ast.BetweenExpr{Expr: a, Lo: lo, Hi: hi, Not: n.Not}, nil
	case "in":
		head, err := kid(0)
		if err != nil {
			return nil, err
		}
		in := &ast.InExpr{Expr: head, Not: n.Not}
		for i := 1; i < len(n.Kids); i++ {
			item, err := kid(i)
			if err != nil {
				return nil, err
			}
			in.List = append(in.List, item)
		}
		return in, nil
	case "func":
		fc := &ast.FuncCall{
			Name:     &ast.QualifiedIdent{Parts: []*ast.Ident{{Unquoted: n.Raw}}},
			Star:     n.Star,
			Distinct: n.Not,
		}
		for i := range n.Kids {
			a, err := kid(i)
			if err != nil {
				return nil, err
			}
			fc.Args = append(fc.Args, a)
		}
		return fc, nil
	case "case":
		ce := &ast.CaseExpr{}
		i := 0
		hasOperand := false
		hasElse := false
		for _, c := range n.Raw {
			if c == 'o' {
				hasOperand = true
			}
			if c == 'e' {
				hasElse = true
			}
		}
		if hasOperand {
			op, err := kid(i)
			if err != nil {
				return nil, err
			}
			ce.Operand = op
			i++
		}
		end := len(n.Kids)
		if hasElse {
			end--
		}
		for ; i+1 < end; i += 2 {
			cond, err := kid(i)
			if err != nil {
				return nil, err
			}
			res, err := kid(i + 1)
			if err != nil {
				return nil, err
			}
			ce.Whens = append(ce.Whens, ast.WhenClause{Cond: cond, Result: res})
		}
		if hasElse {
			els, err := kid(len(n.Kids) - 1)
			if err != nil {
				return nil, err
			}
			ce.Else = els
		}
		return ce, nil
	case "cast":
		k, err := kid(0)
		if err != nil {
			return nil, err
		}
		return &ast.CastExpr{Expr: k, Type: &ast.DataType{Name: []byte(n.Type)}}, nil
	}
	return nil, fmt.Errorf("sql: corrupt stored expression kind %q", n.Kind)
}

func mustExpr(n *exprNode) ast.Expr {
	e, _ := nodeToExpr(n)
	return e
}

// parseScalarExpr parses a standalone expression by embedding it in a
// SELECT ... WHERE. The returned AST is serialized by callers before
// the parser is released (serializeExpr copies everything it needs).
func parseScalarExpr(text string) (ast.Expr, error) {
	p, stmt, err := checkoutParser("SELECT 1 WHERE " + text)
	if err != nil {
		return nil, err
	}
	defer releaseParser(p)
	sel, ok := stmt.(*ast.SelectStmt)
	if !ok || sel.Where == nil {
		return nil, fmt.Errorf("sql: could not parse expression %q", text)
	}
	return sel.Where, nil
}
