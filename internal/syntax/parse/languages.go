package parse

import (
	"context"
	"errors"
	"time"

	"github.com/skarm/scout/internal/buildinfo"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/internal/syntax/sqlsyntax"
)

const scriptAdapterVersion = "2"

type (
	scriptBackend struct {
		language string
		timeout  time.Duration
	}
	sqlBackend struct{}
)

func languageBackends(timeout time.Duration) []Backend {
	out := []Backend{goBackend{}, shellBackend{}, jsonBackend{}, goModBackend{}, sqlBackend{}}
	if scriptsyntax.Available() {
		out = append(out, scriptBackend{language: language.JavaScript, timeout: timeout}, scriptBackend{language: language.TypeScript, timeout: timeout})
	}

	return out
}

func (b scriptBackend) Descriptor() Descriptor {
	version := buildinfo.ModuleVersion("github.com/tree-sitter/tree-sitter-" + b.language)

	return Descriptor{
		ID:        "tree-sitter-" + b.language,
		Language:  b.language,
		Version:   version + "-adapter" + scriptAdapterVersion,
		UnitBytes: scriptsyntax.MaxBytes,
		ScanBytes: MaxScanBytes,
	}
}

func (b scriptBackend) Parse(ctx context.Context, v source.View) (any, error) {
	tree, err := scriptsyntax.ParseWithTimeout(ctx, b.language, v.Text(), b.timeout)
	if errors.Is(err, scriptsyntax.ErrLimit) {
		err = &Failure{Category: CodeLimit}
	}

	return tree, err
}

func (sqlBackend) Descriptor() Descriptor {
	return Descriptor{
		ID:        "sql-bounded-tokens",
		Language:  language.SQL,
		Version:   "1",
		UnitBytes: sqlsyntax.MaxBytes,
		ScanBytes: MaxScanBytes,
	}
}

func (sqlBackend) Parse(ctx context.Context, v source.View) (any, error) {
	tree, err := sqlsyntax.Parse(ctx, v.Text())
	if errors.Is(err, sqlsyntax.ErrLimit) {
		err = &Failure{Category: CodeLimit}
	} else if err == nil && tree.Limited {
		err = &Failure{Category: CodeUnsupportedSyntax}
	}

	return tree, err
}
