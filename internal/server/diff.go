package server

import (
	"fmt"
	"strings"
)

type diffOp byte

const (
	diffEqual  diffOp = ' '
	diffDelete diffOp = '-'
	diffInsert diffOp = '+'
)

type diffLine struct {
	op   diffOp
	text string
}

const maxLCSLines = 1500

// unifiedDiff produces a standard unified diff between oldText and newText.
// Returns "" if the two texts are identical.
func unifiedDiff(oldLabel, newLabel, oldText, newText string) string {
	if oldText == newText {
		return ""
	}
	a := splitLines(oldText)
	b := splitLines(newText)

	var ops []diffLine
	if len(a)*len(b) <= maxLCSLines*maxLCSLines && len(a) <= maxLCSLines && len(b) <= maxLCSLines {
		ops = lcsDiff(a, b)
	} else {
		ops = simpleTrimDiff(a, b)
	}

	const ctx = 3
	type hunk struct {
		start, end int // indices into ops
	}

	var hunks []hunk
	inHunk := false
	curStart, lastChange := 0, 0
	for i, op := range ops {
		if op.op != diffEqual {
			if !inHunk {
				curStart = i - ctx
				if curStart < 0 {
					curStart = 0
				}
				inHunk = true
			}
			lastChange = i
		} else if inHunk && i-lastChange > ctx*2 {
			end := lastChange + ctx + 1
			if end > len(ops) {
				end = len(ops)
			}
			hunks = append(hunks, hunk{start: curStart, end: end})
			inHunk = false
		}
	}
	if inHunk {
		end := lastChange + ctx + 1
		if end > len(ops) {
			end = len(ops)
		}
		hunks = append(hunks, hunk{start: curStart, end: end})
	}
	if len(hunks) == 0 {
		oldHasNL := strings.HasSuffix(oldText, "\n")
		newHasNL := strings.HasSuffix(newText, "\n")
		if oldHasNL != newHasNL {
			lines := a
			if len(lines) == 0 {
				lines = b
			}
			lastIdx := len(lines)
			lastLine := ""
			if lastIdx > 0 {
				lastLine = lines[lastIdx-1]
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "--- %s\n+++ %s\n", oldLabel, newLabel)
			fmt.Fprintf(&sb, "@@ -%d,1 +%d,1 @@\n", lastIdx, lastIdx)
			sb.WriteByte('-')
			sb.WriteString(lastLine)
			sb.WriteByte('\n')
			if !oldHasNL {
				sb.WriteString("\\ No newline at end of file\n")
			}
			sb.WriteByte('+')
			sb.WriteString(lastLine)
			sb.WriteByte('\n')
			if !newHasNL {
				sb.WriteString("\\ No newline at end of file\n")
			}
			return sb.String()
		}
		return ""
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", oldLabel, newLabel)

	// Precompute 1-based line numbers at each op index.
	oldPos := make([]int, len(ops)+1)
	newPos := make([]int, len(ops)+1)
	ol, nl := 1, 1
	for i, op := range ops {
		oldPos[i] = ol
		newPos[i] = nl
		switch op.op {
		case diffEqual:
			ol++
			nl++
		case diffDelete:
			ol++
		case diffInsert:
			nl++
		}
	}
	oldPos[len(ops)] = ol
	newPos[len(ops)] = nl

	for _, h := range hunks {
		oStart := oldPos[h.start]
		nStart := newPos[h.start]
		oCount := oldPos[h.end] - oStart
		nCount := newPos[h.end] - nStart
		if oCount == 0 && oStart > 0 {
			oStart--
		}
		if nCount == 0 && nStart > 0 {
			nStart--
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", oStart, oCount, nStart, nCount)
		for i := h.start; i < h.end; i++ {
			sb.WriteByte(byte(ops[i].op))
			sb.WriteString(ops[i].text)
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// lcsDiff computes a minimal line edit script using prefix/suffix trimming + DP LCS.
func lcsDiff(a, b []string) []diffLine {
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	var out []diffLine
	for i := 0; i < prefix; i++ {
		out = append(out, diffLine{op: diffEqual, text: a[i]})
	}

	am := a[prefix : len(a)-suffix]
	bm := b[prefix : len(b)-suffix]
	m, n := len(am), len(bm)

	if m > 0 && n > 0 {
		dp := make([][]int32, m+1)
		for i := range dp {
			dp[i] = make([]int32, n+1)
		}
		for i := m - 1; i >= 0; i-- {
			for j := n - 1; j >= 0; j-- {
				if am[i] == bm[j] {
					dp[i][j] = dp[i+1][j+1] + 1
				} else if dp[i+1][j] >= dp[i][j+1] {
					dp[i][j] = dp[i+1][j]
				} else {
					dp[i][j] = dp[i][j+1]
				}
			}
		}
		i, j := 0, 0
		for i < m && j < n {
			if am[i] == bm[j] {
				out = append(out, diffLine{op: diffEqual, text: am[i]})
				i++
				j++
			} else if dp[i+1][j] >= dp[i][j+1] {
				out = append(out, diffLine{op: diffDelete, text: am[i]})
				i++
			} else {
				out = append(out, diffLine{op: diffInsert, text: bm[j]})
				j++
			}
		}
		for i < m {
			out = append(out, diffLine{op: diffDelete, text: am[i]})
			i++
		}
		for j < n {
			out = append(out, diffLine{op: diffInsert, text: bm[j]})
			j++
		}
	} else {
		for _, line := range am {
			out = append(out, diffLine{op: diffDelete, text: line})
		}
		for _, line := range bm {
			out = append(out, diffLine{op: diffInsert, text: line})
		}
	}

	for i := len(a) - suffix; i < len(a); i++ {
		out = append(out, diffLine{op: diffEqual, text: a[i]})
	}
	return out
}

// simpleTrimDiff is a linear-space fallback for very large files.
func simpleTrimDiff(a, b []string) []diffLine {
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}
	var out []diffLine
	for i := 0; i < prefix; i++ {
		out = append(out, diffLine{op: diffEqual, text: a[i]})
	}
	for i := prefix; i < len(a)-suffix; i++ {
		out = append(out, diffLine{op: diffDelete, text: a[i]})
	}
	for i := prefix; i < len(b)-suffix; i++ {
		out = append(out, diffLine{op: diffInsert, text: b[i]})
	}
	for i := len(a) - suffix; i < len(a); i++ {
		out = append(out, diffLine{op: diffEqual, text: a[i]})
	}
	return out
}
