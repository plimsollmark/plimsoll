package main

import (
	"path/filepath"
	"testing"

	"github.com/plimsollmark/plimsoll/internal/pagetest"
)

// The first difference is found in every column of the record, the force included: the page
// had looked at the position and the angle alone, which differ a tick after the force that
// moves them.
func TestFirstDifferenceReadsEveryColumn(t *testing.T) {
	const per = (width + 1) * 8
	a := make([]byte, ticks*per)
	if k := firstDifference(a, a); k != ticks {
		t.Errorf("equal records differ at tick %d", k)
	}
	for col := 0; col <= width; col++ {
		b := make([]byte, len(a))
		b[1*per+col*8] = 1
		b[2*per] = 1
		if k := firstDifference(a, b); k != 1 {
			t.Errorf("column %d differs at tick 1; got tick %d", col, k)
		}
	}
}

// The committed docs/examples/oracle/index.html carries every literal run of page.html, the
// template a run writes it from, in the template's order (internal/pagetest says why).
func TestCommittedPageCarriesEveryLineOfItsTemplate(t *testing.T) {
	pagetest.CarriesTemplate(t, pageTemplate, filepath.Join("..", "..", "docs", "examples", "oracle", "index.html"),
		"go run ./examples/oracle")
}
