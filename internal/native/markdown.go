package native

import (
	"image"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"gioui.org/layout"
	"gioui.org/unit"

	"SyslogStudio/internal/native/kit"
)

// The assistant answers in Markdown. It is read here as far as answers are
// written — headings, lists, tables, paragraphs, bold, code and links — and
// anything else is shown as text. Nothing is fetched or opened: a link is its
// text, so an answer a message influenced cannot send anything anywhere.

type noteKind int

const (
	notePara noteKind = iota
	noteHeading
	noteItem
	noteCode
	noteRule
	noteTable
)

// noteBlock is a heading, an item of a list, a paragraph, a line of a code
// block or a rule.
type noteBlock struct {
	kind noteKind
	// level is a heading's (1 to 6) or an item's depth (from 0).
	level int
	// mark is an item's: a bullet, or its number.
	mark  string
	spans []kit.Span
	// code is a code block's line, as written.
	code string
	// rows are a table's, its header first.
	rows [][][]kit.Span
}

var (
	noteHeadingRe = regexp.MustCompile(`^(#{1,6})\s+(.*?)\s*#*\s*$`)
	noteItemRe    = regexp.MustCompile(`^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$`)
	noteTableRe   = regexp.MustCompile(`^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$`)
	noteRuleRe    = regexp.MustCompile(`^\s{0,3}([-*_])(\s*[-*_]){2,}\s*$`)
)

// parseNotes reads Markdown into blocks. A line indented under an item
// continues it; a blank line ends a paragraph or an item.
func parseNotes(md string) []noteBlock {
	var out []noteBlock
	var para []string
	inItem, fenced := false, false
	end := func() {
		if len(para) > 0 {
			out = append(out, noteBlock{kind: notePara, spans: noteSpans(strings.Join(para, " "))})
			para = nil
		}
	}
	// itemText is the item being read, joined when the list is done with it.
	var itemText []string
	endItem := func() {
		if inItem && len(out) > 0 {
			out[len(out)-1].spans = noteSpans(strings.Join(itemText, " "))
		}
		inItem, itemText = false, nil
	}
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			end()
			endItem()
			fenced = !fenced
			continue
		}
		if fenced {
			out = append(out, noteBlock{kind: noteCode, code: line})
			continue
		}
		if trimmed == "" {
			end()
			endItem()
			continue
		}
		if m := noteHeadingRe.FindStringSubmatch(trimmed); m != nil && !startsIndented(line) {
			end()
			endItem()
			out = append(out, noteBlock{kind: noteHeading, level: len(m[1]), spans: noteSpans(m[2])})
			continue
		}
		if strings.HasPrefix(trimmed, "|") && i+1 < len(lines) && noteTableRe.MatchString(lines[i+1]) {
			end()
			endItem()
			b := noteBlock{kind: noteTable, rows: [][][]kit.Span{tableCells(trimmed)}}
			for i += 2; i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "|"); i++ {
				b.rows = append(b.rows, tableCells(strings.TrimSpace(lines[i])))
			}
			i--
			out = append(out, b)
			continue
		}
		if noteRuleRe.MatchString(line) {
			end()
			endItem()
			out = append(out, noteBlock{kind: noteRule})
			continue
		}
		if m := noteItemRe.FindStringSubmatch(line); m != nil {
			end()
			endItem()
			mark := "•"
			if c := m[2][len(m[2])-1]; c == '.' || c == ')' {
				mark = m[2]
			}
			out = append(out, noteBlock{kind: noteItem, level: indentOf(m[1]) / 2, mark: mark})
			inItem, itemText = true, []string{m[3]}
			continue
		}
		if inItem {
			itemText = append(itemText, trimmed)
			continue
		}
		para = append(para, trimmed)
	}
	end()
	endItem()
	return out
}

// tableCells are a table's line cut at its bars, one written \| being text.
func tableCells(line string) [][]kit.Span {
	line = strings.TrimPrefix(line, "|")
	if strings.HasSuffix(line, "|") && !strings.HasSuffix(line, `\|`) {
		line = strings.TrimSuffix(line, "|")
	}
	const bar = "\x00"
	var out [][]kit.Span
	for _, cell := range strings.Split(strings.ReplaceAll(line, `\|`, bar), "|") {
		out = append(out, noteSpans(strings.TrimSpace(strings.ReplaceAll(cell, bar, "|"))))
	}
	return out
}

// startsIndented is a line four spaces in, which Markdown does not read as a
// heading.
func startsIndented(line string) bool {
	return indentOf(line[:len(line)-len(strings.TrimLeft(line, " \t"))]) >= 4
}

// indentOf counts a tab as four spaces.
func indentOf(ws string) int {
	n := 0
	for _, r := range ws {
		if r == '\t' {
			n += 4
		} else {
			n++
		}
	}
	return n
}

// noteSpans reads a line's emphasis: **bold** and __bold__, `code`, a link
// as its text, *emphasis* and _emphasis_ as plain text, and a backslash
// escaping the character after it.
func noteSpans(s string) []kit.Span {
	var out []kit.Span
	var cur strings.Builder
	bold := false
	emit := func() {
		if cur.Len() > 0 {
			out = append(out, kit.Span{Text: cur.String(), Bold: bold})
			cur.Reset()
		}
	}
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == '\\' && i+1 < len(rs) && strings.ContainsRune("\\`*_[]()#+-.!<>|~", rs[i+1]):
			cur.WriteRune(rs[i+1])
			i++
		case r == '`':
			n := run(rs, i, '`')
			if j := closing(rs, i+n, strings.Repeat("`", n)); j >= 0 {
				emit()
				out = append(out, kit.Span{Text: strings.TrimSpace(string(rs[i+n : j])), Code: true})
				i = j + n - 1
				continue
			}
			cur.WriteString(string(rs[i : i+n]))
			i += n - 1
		case (r == '*' || r == '_') && i+1 < len(rs) && rs[i+1] == r:
			// Bold opens before a word and closes after one; anything else
			// is two characters.
			if bold || (i+2 < len(rs) && rs[i+2] != ' ' && closing(rs, i+2, string([]rune{r, r})) >= 0) {
				emit()
				bold = !bold
				i++
				continue
			}
			cur.WriteString(string([]rune{r, r}))
			i++
		case (r == '*' || r == '_') && emphasis(rs, i):
			// Emphasis is shown as plain text: its markers go.
		case r == '[':
			if text, j, ok := link(rs, i); ok {
				cur.WriteString(text)
				i = j
				continue
			}
			cur.WriteRune(r)
		default:
			cur.WriteRune(r)
		}
	}
	emit()
	return out
}

// run is how many times r repeats from i.
func run(rs []rune, i int, r rune) int {
	n := 0
	for i+n < len(rs) && rs[i+n] == r {
		n++
	}
	return n
}

// closing is where the delimiter next appears from i, or -1.
func closing(rs []rune, i int, delim string) int {
	d := []rune(delim)
	for j := max(i, 0); j+len(d) <= len(rs); j++ {
		if slices.Equal(rs[j:j+len(d)], d) {
			return j
		}
	}
	return -1
}

// emphasis says a single * or _ opens or closes emphasis: against a letter
// or a digit on one side and not on the other — `*word*.` — and not inside a
// word for _ (snake_case_names keep theirs), nor between two numbers (2*3).
func emphasis(rs []rune, i int) bool {
	word := func(j int) bool {
		return j >= 0 && j < len(rs) && (unicode.IsLetter(rs[j]) || unicode.IsDigit(rs[j]))
	}
	before, after := word(i-1), word(i+1)
	if rs[i] == '_' && before && after {
		return false
	}
	return before != after
}

// link reads [text](target) from i, and says where it ends.
func link(rs []rune, i int) (string, int, bool) {
	j := closing(rs, i+1, "]")
	if j < 0 || j+1 >= len(rs) || rs[j+1] != '(' {
		return "", 0, false
	}
	k := closing(rs, j+2, ")")
	if k < 0 {
		return "", 0, false
	}
	var text strings.Builder
	for _, sp := range noteSpans(string(rs[i+1 : j])) {
		text.WriteString(sp.Text)
	}
	return text.String(), k, true
}

// itemMark is an item's mark as drawn: a bullet by depth, or its number.
func itemMark(b noteBlock) string {
	if b.mark != "•" {
		return b.mark
	}
	return []string{"•", "◦", "▪"}[min(b.level, 2)]
}

// noteView draws a block of the notes: a heading in bold with room above it,
// an item behind its mark and indented by its depth, a paragraph, a line of
// code, a rule.
func (u *ui) noteView(gtx C, blocks []noteBlock, i int) D {
	th := u.th
	c := th.C
	b := blocks[i]
	top := unit.Dp(0)
	if i > 0 {
		switch {
		case b.kind == noteHeading:
			top = 10
		case b.kind == noteCode && blocks[i-1].kind == noteCode:
		case b.kind == noteItem && blocks[i-1].kind == noteItem:
			top = 3
		default:
			top = 6
		}
	}
	return layout.Inset{Top: top}.Layout(gtx, func(gtx C) D {
		switch b.kind {
		case noteHeading:
			size := unit.Sp(15)
			if b.level >= 3 {
				size = 13.5
			}
			spans := make([]kit.Span, len(b.spans))
			for j, sp := range b.spans {
				sp.Bold = !sp.Code
				spans[j] = sp
			}
			return th.Rich(size, c.Text, spans...).Layout(gtx)
		case noteItem:
			return layout.Inset{Left: unit.Dp(16 * b.level)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						d := th.Label(13, c.TextLight, itemMark(b)).Layout(gtx)
						d.Size.X = max(d.Size.X+gtx.Dp(6), gtx.Dp(16))
						return d
					}),
					layout.Flexed(1, th.Rich(13, c.Text, b.spans...).Layout),
				)
			})
		case noteCode:
			return th.Code(12, c.TextLight, b.code).Wrapped(8).Layout(gtx)
		case noteTable:
			return u.noteTableView(gtx, b.rows)
		case noteRule:
			return th.Rule(gtx)
		}
		return th.Rich(13, c.Text, b.spans...).Layout(gtx)
	})
}

// noteTableView draws a table's rows, each column as wide as what it holds
// asks for among the others.
func (u *ui) noteTableView(gtx C, rows [][][]kit.Span) D {
	th, c := u.th, u.th.C
	var widths []float32
	for _, r := range rows {
		for i, cell := range r {
			n := 0
			for _, sp := range cell {
				n += len([]rune(sp.Text))
				if sp.Code {
					// The monospace is wider, and a name is not broken.
					n += 2 + len([]rune(sp.Text))/4
				}
			}
			if i == len(widths) {
				widths = append(widths, 4)
			}
			widths[i] = max(widths[i], float32(min(n, 32)))
		}
	}
	lines := make([]layout.FlexChild, 0, 2*len(rows))
	for i, r := range rows {
		lines = append(lines, layout.Rigid(func(gtx C) D {
			cells := make([]layout.FlexChild, len(widths))
			for j := range widths {
				cells[j] = layout.Flexed(widths[j], func(gtx C) D {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					if j >= len(r) {
						return D{Size: image.Pt(gtx.Constraints.Max.X, 0)}
					}
					spans, col := r[j], c.Text
					if i == 0 {
						col = c.Muted
						spans = slices.Clone(spans)
						for k := range spans {
							spans[k].Bold = !spans[k].Code
						}
					}
					return layout.Inset{Top: 4, Bottom: 4, Right: 8}.Layout(gtx, func(gtx C) D {
						d := th.Rich(12, col, spans...).Layout(gtx)
						d.Size.X = gtx.Constraints.Max.X
						return d
					})
				})
			}
			return layout.Flex{}.Layout(gtx, cells...)
		}))
		if i < len(rows)-1 {
			lines = append(lines, layout.Rigid(th.Rule))
		}
	}
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx, lines...)
}
