package shellsyntax

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/skarm/scout/internal/syntax/source"
)

const (
	codeEmptyGroup                     = "empty_group"
	codeExpectedCommand                = "expected_command"
	codeExpectedSeparator              = "expected_separator"
	codeInvalidText                    = "invalid_text"
	codeMissingConditionalCommand      = "missing_conditional_command"
	codeMissingRedirectTarget          = "missing_redirect_target"
	codeNodeLimit                      = "node_limit"
	codeUnclosedCase                   = "unclosed_case"
	codeUnclosedGroup                  = "unclosed_group"
	codeUnclosedSubstitutionOrGroup    = "unclosed_substitution_or_group"
	codeUnexpectedClose                = "unexpected_close"
	codeUnsupportedArrayAssignment     = "unsupported_array_assignment"
	codeUnsupportedCompoundCommand     = "unsupported_compound_command"
	codeUnsupportedFunctionDeclaration = "unsupported_function_declaration"
	codeUnsupportedHeredocDelimiter    = "unsupported_heredoc_delimiter"
	codeWordAfterCase                  = "word_after_case"
	codeWordAfterGroup                 = "word_after_group"
)

// Error contains only scanner-owned codes and a physical byte offset.
// Do not put source text, command names or parameter values in parse errors.
type Error struct {
	Code   string
	Offset int
}

type budget struct {
	ctx   context.Context
	nodes int
}

type token struct {
	kind string
	span source.Span
	word *Word
}

type listKind uint8

const (
	keywordIf       = "if"
	keywordThen     = "then"
	keywordElif     = "elif"
	keywordElse     = "else"
	keywordFi       = "fi"
	keywordFor      = "for"
	keywordWhile    = "while"
	keywordUntil    = "until"
	keywordDo       = "do"
	keywordDone     = "done"
	keywordCase     = "case"
	keywordEsac     = "esac"
	keywordIn       = "in"
	keywordSelect   = "select"
	keywordFunction = "function"
	keywordCoproc   = "coproc"
	keywordTime     = "time"
	tokenNegation   = "!"
	tokenOpenBrace  = "{"
	tokenCloseBrace = "}"
	tokenOpenTest   = "[["
	tokenCloseTest  = "]]"
)

const (
	topLevelList listKind = iota
	parenthesizedList
	caseArmList
)

type parser struct {
	text           string
	at, end, depth int
	budget         *budget
	look           *token
	pending        []*Redirect
}

// Here-document delimiter words undergo quote removal, never parameter expansion.
type delimiterQuotes struct {
	quote  byte
	quoted bool
}

func Parse(ctx context.Context, text string) (*File, error) {
	if ctx == nil {
		return nil, errors.New("nil shell parser context")
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if len(text) > MaxBytes {
		return nil, &Error{Code: codeByteLimit}
	}

	if !utf8.ValidString(text) || strings.IndexByte(text, 0) >= 0 {
		return nil, &Error{Code: codeInvalidText}
	}

	p := parser{text: text, end: len(text), budget: &budget{ctx: ctx}}

	return p.list(topLevelList)
}

func (e *Error) Error() string { return "shell syntax: " + e.Code }

func (p *parser) fail(code string) error { return &Error{Code: code, Offset: p.at} }

func (p *parser) tick() error {
	if err := p.budget.ctx.Err(); err != nil {
		return err
	}

	p.budget.nodes++
	if p.budget.nodes > MaxNodes {
		return p.fail(codeNodeLimit)
	}

	return nil
}

func (p *parser) child(start, end int) (*parser, error) {
	if p.depth >= MaxDepth {
		return nil, p.fail(codeDepthLimit)
	}

	return &parser{text: p.text, at: start, end: end, depth: p.depth + 1, budget: p.budget}, nil
}

func (p *parser) peek() (token, error) {
	if p.look != nil {
		return *p.look, nil
	}

	t, err := p.lex()
	if err == nil {
		p.look = &t
	}

	return t, err
}
func (p *parser) take() (token, error) { t, e := p.peek(); p.look = nil; return t, e }

func (p *parser) list(kind listKind) (*File, error) {
	out := &File{}

	for {
		t, err := p.skipNewlines()
		if err != nil {
			return out, err
		}

		if p.caseArmEnd(t, kind) {
			return out, nil
		}

		if t.kind == tokenEOF || t.kind == tokenCloseParen {
			return out, p.listEnd(t.kind, kind)
		}

		s, err := p.statement()
		if err != nil {
			return out, err
		}

		if err := p.statementSeparator(s, kind); err != nil {
			return out, err
		}

		out.Statements = append(out.Statements, s)
		if s.Next == AndThen || s.Next == OrElse {
			if err := p.conditionalContinuation(kind); err != nil {
				return out, err
			}
		}
	}
}

func (p *parser) listEnd(end string, kind listKind) error {
	// A child parser cannot leave a heredoc for its parent to consume.
	if len(p.pending) > 0 {
		return p.fail(codeMissingHeredoc)
	}

	if end == tokenEOF {
		switch kind {
		case caseArmList:
			return p.fail(codeUnclosedCase)
		case parenthesizedList:
			return p.fail(codeUnclosedSubstitutionOrGroup)
		}

		return nil
	}

	if kind == parenthesizedList {
		return nil
	}

	return p.fail(codeUnexpectedClose)
}

func (p *parser) skipNewlines() (token, error) {
	for {
		t, err := p.peek()
		if err != nil {
			return t, err
		}

		if t.kind != tokenNewline {
			return t, nil
		}

		_, _ = p.take()
		if err := p.hereBodies(); err != nil {
			return token{}, err
		}
	}
}

func (p *parser) statementSeparator(s *Statement, kind listKind) error {
	t, err := p.peek()
	if err != nil {
		return err
	}

	switch t.kind {
	case tokenNewline, sequence, AndThen, OrElse, Background:
		_, _ = p.take()

		s.Next = t.kind
		if t.kind == tokenNewline {
			return p.hereBodies()
		}
	case tokenEndCase:
		if kind != caseArmList {
			// Preserve the classification of this operator outside a case.
			return &Error{Code: codeUnsupportedOperator, Offset: t.span.Start}
		}
	case tokenEOF, tokenCloseParen:
	default:
		return p.fail(codeExpectedSeparator)
	}

	return nil
}

func (p *parser) conditionalContinuation(kind listKind) error {
	t, err := p.skipNewlines()
	if err != nil {
		return err
	}

	if t.kind == tokenEOF || t.kind == tokenCloseParen || p.caseArmEnd(t, kind) {
		return p.fail(codeMissingConditionalCommand)
	}

	return nil
}

func (p *parser) statement() (*Statement, error) {
	if err := p.tick(); err != nil {
		return nil, err
	}

	c, err := p.command()
	if err != nil {
		return nil, err
	}

	s := &Statement{Span: c.Span, Commands: []*Command{c}}

	for {
		t, err := p.peek()
		if err != nil {
			return nil, err
		}

		if t.kind != Pipe && t.kind != PipeWithStderr {
			break
		}

		_, _ = p.take() // peek already checked and cached this token.

		s.Pipes = append(s.Pipes, t.kind)

		if _, err = p.skipNewlines(); err != nil {
			return nil, err
		}

		c, err = p.command()
		if err != nil {
			return nil, err
		}

		s.Commands = append(s.Commands, c)
		s.Span.End = c.Span.End
	}

	return s, nil
}

func (p *parser) command() (*Command, error) {
	if err := p.tick(); err != nil {
		return nil, err
	}

	t, err := p.peek()
	if err != nil {
		return nil, err
	}

	c := &Command{Span: source.Span{Start: t.span.Start, End: t.span.End}}
	switch {
	case t.kind == tokenOpenParen:
		if err := p.commandGroup(c); err != nil {
			return nil, err
		}
	case p.keyword(t, keywordCase):
		if err := p.commandCase(c); err != nil {
			return nil, err
		}
	}

	return p.commandWords(c)
}

func (p *parser) commandGroup(c *Command) error {
	_, _ = p.take() // peek already checked and cached this token.

	q, err := p.child(p.at, p.end)
	if err != nil {
		return err
	}

	c.Subshell, err = q.list(parenthesizedList)
	if err != nil {
		return err
	}

	if len(c.Subshell.Statements) == 0 {
		return p.fail(codeEmptyGroup)
	}

	closing, err := q.take()
	if err != nil || closing.kind != tokenCloseParen {
		return p.fail(codeUnclosedGroup)
	}

	p.at = q.at
	c.Span.End = closing.span.End

	return nil
}

func (p *parser) commandWords(c *Command) (*Command, error) {
	for {
		t, err := p.peek()
		if err != nil {
			return nil, err
		}

		switch {
		case redirection(t.kind):
			r, err := p.redirect("")
			if err != nil {
				return nil, err
			}

			c.Redirects = append(c.Redirects, r)
			c.Span.End = r.Span.End
		case t.kind == tokenWord:
			if err := p.commandToken(c, t.word); err != nil {
				return nil, err
			}
		default:
			if t.kind == tokenOpenParen && p.functionHead(c, t) {
				return nil, &Error{Code: codeUnsupportedFunctionDeclaration, Offset: c.Span.Start}
			}

			if t.kind == tokenOpenParen && p.arrayAssignmentHead(c, t) {
				return nil, &Error{Code: codeUnsupportedArrayAssignment, Offset: t.span.Start}
			}

			if c.empty() {
				return nil, p.fail(codeExpectedCommand)
			}

			return c, nil
		}
	}
}

func (p *parser) arrayAssignmentHead(c *Command, open token) bool {
	if len(c.Words) != 0 || len(c.Assignments) == 0 || open.span.Start != c.Span.End {
		return false
	}

	a := c.Assignments[len(c.Assignments)-1]

	return a.Value != nil && a.Value.Span.Start == open.span.Start
}

func (p *parser) functionHead(c *Command, open token) bool {
	if len(c.Words) != 1 || len(c.Assignments) != 0 || len(c.Redirects) != 0 {
		return false
	}

	name, literal := c.Words[0].Literal()
	if !literal || c.Words[0].Quoted || !shellIdentifier(name) {
		return false
	}

	tail := strings.TrimLeft(p.text[open.span.End:p.end], " \t")
	rest, closed := strings.CutPrefix(tail, ")")

	return closed && strings.HasPrefix(strings.TrimLeft(rest, " \t\r\n"), tokenOpenBrace)
}

func (p *parser) commandToken(c *Command, w *Word) error {
	_, _ = p.take()

	handled, err := p.wordRedirect(c, w)
	if err != nil {
		return err
	}

	if handled {
		return nil
	}

	if c.Subshell != nil {
		return p.fail(codeWordAfterGroup)
	}

	if c.Case != nil {
		return p.fail(codeWordAfterCase)
	}

	return p.commandWord(c, w)
}

func (p *parser) wordRedirect(c *Command, w *Word) (bool, error) {
	if v, ok := w.Literal(); ok && !w.Quoted && digits(v) {
		next, err := p.peek()
		if err != nil {
			return false, err
		}

		if redirection(next.kind) && next.span.Start == w.Span.End {
			r, err := p.redirect(v)
			if err != nil {
				return false, err
			}

			r.Span.Start = w.Span.Start
			c.Redirects = append(c.Redirects, r)
			c.Span.End = r.Span.End

			return true, nil
		}
	}

	return false, nil
}

func (p *parser) redirect(fd string) (*Redirect, error) {
	op, err := p.take()
	if err != nil {
		return nil, err
	}

	var t token
	if op.kind == RedirectHereDoc || op.kind == RedirectStripHereDoc {
		t, err = p.heredocWord()
	} else {
		t, err = p.take()
	}

	if err != nil {
		return nil, err
	}

	if t.kind != tokenWord {
		return nil, p.fail(codeMissingRedirectTarget)
	}

	r := &Redirect{Span: source.Span{Start: op.span.Start, End: t.span.End}, Op: op.kind, FD: fd, Target: t.word}
	if op.kind == RedirectHereDoc || op.kind == RedirectStripHereDoc {
		if err := p.heredocRedirect(r, t); err != nil {
			return nil, err
		}
	}

	return r, nil
}

// A heredoc delimiter is quote removal, not parameter/command expansion. Read
// it in that context so END$OF and locale quotes cannot become host lookups.
func (p *parser) heredocWord() (token, error) {
	p.skipTrivia()

	start := p.at
	if err := p.scanDelimiter(); err != nil {
		return token{}, err
	}

	delim, quoted, ok := literalDelimiter(p.text[start:p.at])
	if !ok {
		return token{}, p.fail(codeUnsupportedHeredocDelimiter)
	}

	span := source.Span{Start: start, End: p.at}

	return token{
		kind: tokenWord,
		span: span,
		word: &Word{
			Span:   span,
			Quoted: quoted,
			Parts: []Part{{
				Kind:   PartLiteral,
				Text:   delim,
				Span:   span,
				Quoted: quoted,
			}},
		},
	}, nil
}

func redirection(s string) bool {
	switch s {
	case RedirectInput, RedirectOutput, RedirectAppend, RedirectReadWrite, RedirectClobber, RedirectDuplicateInput, RedirectDuplicateOutput, RedirectHereDoc, RedirectStripHereDoc, RedirectHereString, RedirectBoth, RedirectAppendBoth:
		return true
	}

	return false
}

func assignment(text string, w *Word) (Assignment, bool) {
	s := text[w.Span.Start:w.Span.End]

	i := 0
	for i < len(s) && ident(s[i], i == 0) {
		i++
	}

	if i == 0 || i >= len(s) || s[i] != '=' || len(w.Parts) == 0 || w.Parts[0].Kind != PartLiteral || !strings.HasPrefix(w.Parts[0].Text, s[:i+1]) {
		return Assignment{}, false
	}

	v := *w
	v.Span.Start += i + 1

	v.Parts = append([]Part(nil), w.Parts...)
	v.Parts[0].Text = v.Parts[0].Text[i+1:]
	v.Parts[0].Span.Start += i + 1

	return Assignment{Name: s[:i], Value: &v, Span: w.Span}, true
}

func reserved(s string) bool {
	switch s {
	case keywordIf, keywordThen, keywordElif, keywordElse, keywordFi, keywordFor, keywordWhile, keywordUntil, keywordDo, keywordDone, keywordCase, keywordEsac, keywordIn, keywordSelect, keywordFunction, keywordCoproc, keywordTime, tokenNegation, tokenOpenBrace, tokenCloseBrace, tokenOpenTest, tokenCloseTest:
		return true
	}

	return false
}

func ident(c byte, first bool) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || !first && c >= '0' && c <= '9'
}

func digits(s string) bool {
	if s == "" {
		return false
	}

	for i := range s {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}

	return true
}

func (p *parser) scanDelimiter() error {
	q := delimiterQuotes{}

	for p.at < p.end {
		if err := p.tick(); err != nil {
			return err
		}

		c := p.text[p.at]
		if q.quote == 0 && strings.ContainsRune(" \t\r\n;|&()<>", rune(c)) {
			break
		}

		if c == '\\' && q.quote != '\'' {
			p.at += 2
			if p.at > p.end {
				return p.fail(codeUnsupportedHeredocDelimiter)
			}

			continue
		}

		q.consume(c)

		p.at++
	}

	return nil
}

func invalidDelimiterExpansion(raw string, at int) bool {
	if raw[at] == '`' {
		return true
	}

	return raw[at] == '$' && at+1 < len(raw) && strings.ContainsRune("('", rune(raw[at+1]))
}

func literalDelimiter(raw string) (string, bool, bool) {
	// Bash locale quotes quote the delimiter; no locale lookup is performed.
	if strings.HasPrefix(raw, `$"`) && strings.HasSuffix(raw, `"`) {
		raw = raw[1:]
	}

	var b strings.Builder

	q := delimiterQuotes{}
	for i := 0; i < len(raw); i++ {
		next, value, ok := q.remove(raw, i)
		if !ok {
			return "", false, false
		}

		i = next

		b.WriteString(value)
	}

	return b.String(), q.quoted, q.quote == 0 && b.Len() > 0
}

func (p *parser) commandWord(c *Command, w *Word) error {
	if len(c.Words) == 0 {
		if a, ok := assignment(p.text, w); ok {
			c.Assignments = append(c.Assignments, a)
			c.Span.End = w.Span.End

			return nil
		}

		if !w.Quoted && reserved(p.text[w.Span.Start:w.Span.End]) {
			return p.fail(codeUnsupportedCompoundCommand)
		}
	}

	c.Words = append(c.Words, w)
	c.Span.End = w.Span.End

	return nil
}

func (p *parser) heredocRedirect(r *Redirect, t token) error {
	if _, ok := r.Target.Literal(); !ok {
		raw := p.text[t.span.Start:t.span.End]

		delim, quoted, ok := literalDelimiter(raw)
		if !ok {
			return p.fail(codeUnsupportedHeredocDelimiter)
		}

		r.Target = &Word{
			Span:   t.span,
			Quoted: quoted,
			Parts: []Part{{
				Kind:   PartLiteral,
				Text:   delim,
				Span:   t.span,
				Quoted: quoted,
			}},
		}
	}

	r.QuotedDelimiter = r.Target.Quoted
	p.pending = append(p.pending, r)

	return nil
}

func (c *Command) empty() bool {
	return c.Subshell == nil && c.Case == nil && len(c.Words) == 0 && len(c.Assignments) == 0 && len(c.Redirects) == 0
}

func (q *delimiterQuotes) consume(c byte) bool {
	if c != '\'' && c != '"' {
		return false
	}

	if q.quote == 0 {
		q.quote = c
		q.quoted = true

		return true
	}

	if q.quote == c {
		q.quote = 0
		return true
	}

	return false
}

func (q *delimiterQuotes) escaped(c byte) bool { return c == '\\' && q.quote != '\'' }
func (q *delimiterQuotes) remove(raw string, at int) (int, string, bool) {
	c := raw[at]
	if q.quote == 0 && invalidDelimiterExpansion(raw, at) {
		return at, "", false
	}

	if q.escaped(c) {
		if at+1 == len(raw) {
			return at, "", false
		}

		next := raw[at+1]
		if next == '\n' {
			return at + 1, "", true
		}

		// Double quotes preserve a backslash before an ordinary character.
		// A line continuation removes both bytes and does not itself quote the
		// delimiter, so it must be handled before marking a quoted character.
		if q.quote == '"' && !strings.ContainsRune("$`\\\"", rune(next)) {
			return at, raw[at : at+1], true
		}

		q.quoted = true

		return at + 1, raw[at+1 : at+2], true
	}

	if q.consume(c) {
		return at, "", true
	}

	return at, raw[at : at+1], true
}
