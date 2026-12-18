package client

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
	"time"
)

// WithHTTPClient's comment once said a 6-minute default while New built a
// 7-minute client; a reader lengthening the deadline was told the wrong starting value.
func TestWithHTTPClientCommentStatesTheDefaultTimeout(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "client.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	var doc string
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "WithHTTPClient" {
			doc = fn.Doc.Text()
		}
	}
	if doc == "" {
		t.Fatal("no doc comment on WithHTTPClient")
	}
	want := fmt.Sprintf("a %d-minute timeout", int(defaultHTTPTimeout/time.Minute))
	if !strings.Contains(doc, want) {
		t.Errorf("WithHTTPClient's comment does not say %q (New's default); it says:\n%s", want, doc)
	}
}
