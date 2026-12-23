// Package scriptsyntax captures bounded JavaScript/TypeScript syntax into
// Go-owned trees. It never executes JavaScript, resolves imports or runs Node.
package scriptsyntax

import (
	"context"
	"errors"
	"time"
)

const (
	MaxBytes = 256 << 10
	maxNodes = 16384
	maxDepth = 64
)

// ErrLimit means the parser exceeded its byte, time or syntax-tree budget.
var ErrLimit = errors.New("script parser limit")

type Node struct {
	Kind, Field string
	Start, End  int
	Invalid     bool
	Children    []*Node
}

type Tree struct {
	Root *Node
}

func (n *Node) Child(field string) *Node {
	if n != nil {
		for _, c := range n.Children {
			if c.Field == field {
				return c
			}
		}
	}

	return nil
}

func Parse(ctx context.Context, language, text string) (Tree, error) {
	return ParseWithTimeout(ctx, language, text, time.Second)
}

// ParseWithTimeout shares one deadline across the initial parse, TSX retry and tree capture.
func ParseWithTimeout(ctx context.Context, language, text string, timeout time.Duration) (Tree, error) {
	call, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tree, err := parse(call, language, text)

	if parentErr := ctx.Err(); parentErr != nil {
		return Tree{}, parentErr
	}

	if call.Err() != nil {
		return Tree{}, ErrLimit
	}

	return tree, err
}

// ForParts separates the one-time initializer from the repeated steps in
// execution order. Omitted clauses are nil.
func (n *Node) ForParts() (initializer *Node, steps [3]*Node) {
	return n.Child("initializer"), [3]*Node{n.Child(FieldCondition), n.Child(FieldBody), n.Child("increment")}
}

// IteratesKeys distinguishes for-in property names from for-of elements.
func (n *Node) IteratesKeys() bool {
	if n == nil || n.Kind != KindForInStatement {
		return false
	}

	for _, c := range n.Children {
		if c.Kind == OpIn {
			return true
		}
	}

	return false
}
