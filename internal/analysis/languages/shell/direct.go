package shell

import (
	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/markdown"
	"github.com/skarm/scout/internal/syntax/shellsyntax"
	"github.com/skarm/scout/report"
)

// Only physical, parsed, unconditional simple commands qualify. A function
// body can be visited speculatively by the ordinary capability walk.
func (a *shellWalk) indexDirectCommands(unit document.Unit, tree *shellsyntax.File) {
	a.direct = nil

	a.directStart = unit.Span.Start
	if tree == nil || a.directCommand == nil && a.directWrite == nil || unit.Status != report.UnitParsedLimited ||
		unit.Origin != "file" && unit.Origin != markdown.FencedCode || tree.OmittedExecution {
		return
	}

	a.direct = make(map[*shellsyntax.Command]bool)

	conditional := false
	for _, stmt := range tree.Statements {
		if !conditional && !stmt.Negated && len(stmt.Commands) == 1 {
			a.direct[stmt.Commands[0]] = true
		}

		conditional = stmt.Next == shellsyntax.AndThen || stmt.Next == shellsyntax.OrElse
	}
}

func (a *shellWalk) observeDirectWrite(c *shellsyntax.Command, r *shellsyntax.Redirect, value shellValue) {
	if a.directWrite == nil || !a.direct[c] || !value.known || !shellWritesFile(r.Op, value) {
		return
	}

	at, err := a.view.Original(r.Span)
	if err != nil {
		a.err = err
		return
	}

	a.directWrite(value.text, at, a.directStart)
}

func (a *shellWalk) observeDirectCommand(c *shellsyntax.Command, argv []string) {
	if a.directCommand != nil && a.direct[c] {
		if at, err := a.view.Original(c.Span); err == nil {
			a.directCommand(argv, at, a.directStart)
		} else {
			a.err = err
		}
	}
}
