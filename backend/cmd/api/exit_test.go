package main

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"path/filepath"
	"testing"
)

// os.Exit skips deferred calls. The mutation helper lost its libvirt Close that way, and libvirtd logged an error for every request. No function of any
// command may defer something and call os.Exit after it: return the status to main instead.
func TestNoCommandExitsPastADeferredCall(t *testing.T) {
	files, err := filepath.Glob("../*/*.go")
	if err != nil || len(files) < 10 {
		t.Fatalf("found %d command sources: %v", len(files), err)
	}
	for _, f := range files {
		fset := gotoken.NewFileSet()
		src, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range src.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
				for _, p := range exitsPastDefer(fn.Body) {
					t.Errorf("%s: os.Exit in %s skips a deferred call", fset.Position(p), fn.Name.Name)
				}
			}
		}
	}
}

func exitsPastDefer(body *ast.BlockStmt) (at []gotoken.Pos) {
	deferred := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false // its own defers and exits
		case *ast.DeferStmt:
			deferred = true
		case *ast.CallExpr:
			if s, ok := x.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Exit" && deferred {
				if id, ok := s.X.(*ast.Ident); ok && id.Name == "os" {
					at = append(at, x.Pos())
				}
			}
		}
		return true
	})
	return at
}
