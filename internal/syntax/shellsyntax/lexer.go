package shellsyntax

import (
	"strings"
	"unicode/utf8"

	"github.com/skarm/scout/internal/syntax/source"
)

const (
	codeMissingHeredoc                  = "missing_heredoc"
	codeTrailingEscape                  = "trailing_escape"
	codeUnclosedDoubleQuote             = "unclosed_double_quote"
	codeUnclosedSingleQuote             = "unclosed_single_quote"
	codeUnclosedSubstitution            = "unclosed_substitution"
	codeUnexpectedToken                 = "unexpected_token"
	codeUnsupportedArithmeticExpansion  = "unsupported_arithmetic_expansion"
	codeUnsupportedBacktickSubstitution = "unsupported_backtick_substitution"
	codeUnsupportedDollarQuoting        = "unsupported_dollar_quoting"
	codeUnsupportedOperator             = "unsupported_operator"
	codeUnsupportedParameterExpansion   = "unsupported_parameter_expansion"
)

type wordMode byte

const (
	ordinaryWord     wordMode = 0
	doubleQuotedWord wordMode = '"'
	heredocBodyWord  wordMode = 'h'
)

func (p *parser) lex() (token, error) {
	if err := p.tick(); err != nil {
		return token{}, err
	}

	p.skipTrivia()

	start := p.at
	if start == p.end {
		return token{kind: tokenEOF, span: source.Span{Start: start, End: start}}, nil
	}

	if p.text[p.at] == '\n' {
		p.at++
		return token{kind: tokenNewline, span: source.Span{Start: start, End: p.at}}, nil
	}

	if strings.HasPrefix(p.text[start:p.end], "<(") {
		return p.inputProcessWord(start)
	}

	for _, op := range []string{";;&", ";&", "((", ">("} {
		if strings.HasPrefix(p.text[p.at:p.end], op) {
			return token{}, p.fail(codeUnsupportedOperator)
		}
	}

	for _, op := range []string{RedirectAppendBoth, RedirectStripHereDoc, RedirectHereString, AndThen, OrElse, PipeWithStderr, RedirectAppend, RedirectHereDoc, RedirectDuplicateInput, RedirectDuplicateOutput, RedirectReadWrite, RedirectClobber, RedirectBoth, tokenEndCase, sequence, Background, Pipe, tokenOpenParen, tokenCloseParen, RedirectInput, RedirectOutput} {
		if strings.HasPrefix(p.text[p.at:p.end], op) {
			p.at += len(op)
			return token{kind: op, span: source.Span{Start: start, End: p.at}}, nil
		}
	}

	return p.lexWord(start)
}

// An input process substitution yields a generated path. Only standalone
// words are supported; adjacent fragments must not become separate arguments.
func (p *parser) inputProcessWord(start int) (token, error) {
	if start > 0 && !strings.ContainsRune(" \t\n;|&(", rune(p.text[start-1])) {
		return token{}, p.fail(codeUnsupportedOperator)
	}

	w := &Word{Expands: true, Span: source.Span{Start: start}}

	p.at++
	if err := p.substitution(w, false, start, PartProcessSubstitution); err != nil {
		return token{}, err
	}

	if p.at < p.end && !ordinaryWord.boundary(p.text[p.at]) {
		return token{}, p.fail(codeUnsupportedOperator)
	}

	w.Span.End = p.at

	return token{kind: tokenWord, word: w, span: w.Span}, nil
}

func (p *parser) lexWord(start int) (token, error) {
	w := &Word{Span: source.Span{Start: start}}
	if err := p.parts(w, 0); err != nil {
		return token{}, err
	}

	w.Span.End = p.at
	if p.at == start {
		return token{}, p.fail(codeUnexpectedToken)
	}

	return token{kind: tokenWord, word: w, span: w.Span}, nil
}

func (p *parser) parts(w *Word, mode wordMode) error {
	for p.at < p.end {
		if err := p.budget.ctx.Err(); err != nil {
			return err
		}

		if mode.boundary(p.text[p.at]) {
			if mode == doubleQuotedWord {
				p.at++
			}

			return nil
		}

		if err := p.part(w, mode); err != nil {
			return err
		}
	}

	if mode == doubleQuotedWord {
		return p.fail(codeUnclosedDoubleQuote)
	}

	return nil
}

func (p *parser) part(w *Word, mode wordMode) error {
	start := p.at
	switch p.text[p.at] {
	case '\'':
		if mode == ordinaryWord {
			return p.singleQuotedPart(w, start)
		}
	case '"':
		if mode == ordinaryWord {
			return p.doubleQuotedPart(w, start)
		}
	case '\\':
		return p.escapedPart(w, mode, start)
	case '`':
		return p.fail(codeUnsupportedBacktickSubstitution)
	case '$':
		return p.expansion(w, mode)
	}

	return p.literalPart(w, mode, start)
}

func (p *parser) doubleQuotedPart(w *Word, start int) error {
	w.Quoted = true
	p.at++
	// Preserve the presence of an empty quote in word concatenation.
	if err := p.literal(w, start, p.at, "", true); err != nil {
		return err
	}

	return p.parts(w, '"')
}

func (p *parser) singleQuotedPart(w *Word, start int) error {
	w.Quoted = true
	p.at++
	inner := p.at

	n := strings.IndexByte(p.text[p.at:p.end], '\'')
	if n < 0 {
		return p.fail(codeUnclosedSingleQuote)
	}

	p.at += n + 1

	return p.literal(w, start, p.at, p.text[inner:p.at-1], true)
}

func (p *parser) escapedPart(w *Word, mode wordMode, start int) error {
	p.at++
	if p.at == p.end {
		return p.fail(codeTrailingEscape)
	}

	next := p.text[p.at]
	if width := shellContinuationWidth(p.text[p.at:p.end]); width > 0 {
		p.at += width
		return nil
	}

	if mode != 0 && !strings.ContainsRune("$`\\", rune(next)) && !(mode == '"' && next == '"') {
		return p.literal(w, start, p.at, "\\", mode == '"')
	}

	w.Quoted = true
	_, n := utf8.DecodeRuneInString(p.text[p.at:p.end])
	p.at += n

	return p.literal(w, start, p.at, p.text[start+1:p.at], true)
}

func (p *parser) literalPart(w *Word, mode wordMode, start int) error {
	for p.at < p.end {
		c := p.text[p.at]
		if mode.literalBoundary(c) {
			break
		}

		if mode == 0 && strings.ContainsRune("*?[{}~", rune(c)) {
			w.Expands = true
		}

		p.at++
	}

	return p.literal(w, start, p.at, p.text[start:p.at], mode == '"')
}

func (p *parser) literal(w *Word, start, end int, text string, quoted bool) error {
	if err := p.tick(); err != nil {
		return err
	}

	w.Parts = append(w.Parts, Part{
		Kind:   PartLiteral,
		Text:   text,
		Span:   source.Span{Start: start, End: end},
		Quoted: quoted,
	})

	return nil
}

func (p *parser) expansion(w *Word, mode wordMode) error {
	if err := p.tick(); err != nil {
		return err
	}

	start := p.at
	quoted := mode == doubleQuotedWord

	p.at++
	if p.at == p.end {
		return p.literal(w, start, p.at, "$", quoted)
	}

	c := p.text[p.at]
	if c == '\'' || c == '"' {
		if mode != ordinaryWord {
			return p.literal(w, start, p.at, "$", quoted)
		}

		return p.fail(codeUnsupportedDollarQuoting)
	}

	if c == '(' {
		return p.substitution(w, quoted, start, PartSubstitution)
	}

	return p.parameterExpansion(w, quoted, start, c)
}

func (p *parser) substitution(w *Word, quoted bool, start int, kind string) error {
	p.at++
	if p.at < p.end && p.text[p.at] == '(' {
		return p.fail(codeUnsupportedArithmeticExpansion)
	}

	q, err := p.child(p.at, p.end)
	if err != nil {
		return err
	}

	tree, err := q.list(parenthesizedList)
	if err != nil {
		return err
	}

	closing, err := q.take()
	if err != nil || closing.kind != tokenCloseParen {
		return p.fail(codeUnclosedSubstitution)
	}

	p.at = q.at
	w.Parts = append(w.Parts, Part{
		Kind:   kind,
		Tree:   tree,
		Span:   source.Span{Start: start, End: p.at},
		Quoted: quoted,
	})

	return nil
}

func (p *parser) parameterExpansion(w *Word, quoted bool, start int, c byte) error {
	begin := p.at
	if c == '{' {
		return p.bracedParameter(w, quoted, start)
	}

	if ident(c, true) {
		p.at++
		for p.at < p.end && ident(p.text[p.at], false) {
			p.at++
		}
	} else if strings.ContainsRune("0123456789@*#?$!-", rune(c)) {
		p.at++
	} else {
		return p.literal(w, start, p.at, "$", quoted)
	}

	w.Parts = append(w.Parts, Part{
		Kind: PartParameter,
		Text: p.text[begin:p.at],
		Span: source.Span{
			Start: start,
			End:   p.at,
		},
		Quoted: quoted,
	})

	return nil
}

func (p *parser) hereBodies() error {
	pending := p.pending

	p.pending = nil
	for _, r := range pending {
		delim, _ := r.Target.Literal()
		start := p.at

		end, found, err := p.heredocEnd(r.Op, delim, r.QuotedDelimiter)
		if err != nil {
			return err
		}

		if !found {
			return p.fail(codeMissingHeredoc)
		}

		body := &Word{Span: source.Span{Start: start, End: end}}
		if r.QuotedDelimiter {
			body.Quoted = true
			body.Parts = []Part{{Kind: PartLiteral, Text: p.text[start:end], Span: body.Span, Quoted: true}}
		} else {
			q, err := p.child(start, end)
			if err != nil {
				return err
			}

			if err = q.parts(body, heredocBodyWord); err != nil {
				return err
			}
		}

		if r.Op == RedirectStripHereDoc {
			body.Expands = true
		} // tab-removal is not represented as a constant value

		r.Body = body
		r.BodyVerified = !strings.Contains(p.text[r.Target.Span.Start:r.Target.Span.End], "$\"")
	}

	return nil
}

func (p *parser) skipTrivia() {
	for p.at < p.end {
		if p.text[p.at] == ' ' || p.text[p.at] == '\t' {
			p.at++
			continue
		}

		if strings.HasPrefix(p.text[p.at:p.end], "\\\r\n") {
			p.at += 3
			continue
		}

		if strings.HasPrefix(p.text[p.at:p.end], "\\\n") {
			p.at += 2
			continue
		}

		if p.text[p.at] == '#' {
			for p.at < p.end && p.text[p.at] != '\n' {
				p.at++
			}

			continue
		}

		break
	}
}

func shellContinuationWidth(text string) int {
	if strings.HasPrefix(text, "\r\n") {
		return 2
	}

	if strings.HasPrefix(text, "\n") {
		return 1
	}

	return 0
}

func (p *parser) bracedParameter(w *Word, quoted bool, start int) error {
	p.at++

	begin := p.at
	if p.at+1 < p.end && p.text[p.at+1] == '}' && strings.ContainsRune("@*#?$!-", rune(p.text[p.at])) {
		p.at++
	} else if p.at < p.end && p.text[p.at] >= '0' && p.text[p.at] <= '9' {
		for p.at < p.end && p.text[p.at] >= '0' && p.text[p.at] <= '9' {
			p.at++
		}
	} else if p.at < p.end && ident(p.text[p.at], true) {
		p.at++
		for p.at < p.end && ident(p.text[p.at], false) {
			p.at++
		}
	}

	if p.at == begin || p.at == p.end {
		return p.fail(codeUnsupportedParameterExpansion)
	}

	name := p.text[begin:p.at]

	kind := PartParameter
	if quoted && strings.HasPrefix(p.text[p.at:p.end], ":-.}") {
		kind = PartParameterDefaultDot
		p.at += 3
	} else if quoted && name == "0" {
		if suffix := scriptDirectorySuffix(p.text[p.at:p.end]); suffix != "" {
			kind = PartParameterScriptDir
			p.at += len(suffix) - 1
		}
	}

	if p.text[p.at] != '}' {
		return p.fail(codeUnsupportedParameterExpansion)
	}

	p.at++
	w.Parts = append(w.Parts, Part{
		Kind:   kind,
		Text:   name,
		Span:   source.Span{Start: start, End: p.at},
		Quoted: quoted,
	})

	return nil
}

func scriptDirectorySuffix(text string) string {
	for _, suffix := range []string{"%[/\\\\]*}", "%/*}"} {
		if strings.HasPrefix(text, suffix) {
			return suffix
		}
	}

	return ""
}

func (p *parser) heredocEnd(op, delim string, quoted bool) (int, bool, error) {
	for p.at < p.end {
		line := p.at

		content, err := p.heredocLine(quoted)
		if err != nil {
			return line, false, err
		}

		if content == delim || op == "<<-" && strings.TrimLeft(content, "\t") == delim {
			return line, true, nil
		}
	}

	return p.at, false, nil
}

// An unquoted heredoc joins escaped newlines before checking the delimiter.
// Retain the physical start of the logical line as the end of the body.
func (p *parser) heredocLine(quoted bool) (string, error) {
	var joined strings.Builder

	for {
		if err := p.budget.ctx.Err(); err != nil {
			return "", err
		}

		end, next := shellLine(p.text, p.at, p.end)
		content := p.text[p.at:end]

		p.at = next
		if !quoted && next > end && heredocContinues(content) {
			joined.WriteString(content[:len(content)-1])
			continue
		}

		if joined.Len() == 0 {
			return content, nil
		}

		joined.WriteString(content)

		return joined.String(), nil
	}
}

func heredocContinues(line string) bool {
	at := len(line)
	for at > 0 && line[at-1] == '\\' {
		at--
	}

	return (len(line)-at)%2 != 0
}

func shellLine(text string, start, end int) (int, int) {
	if n := strings.IndexByte(text[start:end], '\n'); n >= 0 {
		return start + n, start + n + 1
	}

	return end, end
}

func (mode wordMode) boundary(c byte) bool {
	switch mode {
	case ordinaryWord:
		return strings.ContainsRune(" \t\n;|&()<>", rune(c))
	case doubleQuotedWord:
		return c == '"'
	default:
		return false
	}
}

func (mode wordMode) literalBoundary(c byte) bool {
	switch c {
	case '$', '`', '\\':
		return true
	}

	switch mode {
	case doubleQuotedWord:
		return c == '"'
	case ordinaryWord:
		return strings.ContainsRune("'\" \t\n;|&()<>", rune(c))
	default:
		return false
	}
}
