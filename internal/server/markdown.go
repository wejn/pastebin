package server

import (
	"bytes"
	"html/template"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
)

var (
	mdEngine = goldmark.New(
		goldmark.WithExtensions(extension.GFM),
		goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	)
	mdSanitizer = newMarkdownSanitizer()
)

func newMarkdownSanitizer() *bluemonday.Policy {
	p := bluemonday.NewPolicy()

	// Block & inline formatting elements emitted by CommonMark + GFM.
	// Deliberately excludes <img>, <picture>, <source>, <video>, <audio>,
	// <iframe>, <object>, <embed>, <svg>, <script>, <style>, <form>, etc.
	// so external resources cannot load (preventing IP leakage) and raw HTML
	// cannot execute scripts.
	p.AllowElements(
		"h1", "h2", "h3", "h4", "h5", "h6",
		"p", "br", "hr", "blockquote", "pre", "code",
		"ul", "ol", "li", "dl", "dt", "dd",
		"table", "thead", "tbody", "tfoot", "tr", "th", "td",
		"strong", "b", "em", "i", "del", "s", "ins", "mark",
		"sub", "sup", "kbd", "abbr", "div", "span",
	)

	// Heading IDs for in-page anchor links.
	p.AllowAttrs("id").Matching(regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)).
		OnElements("h1", "h2", "h3", "h4", "h5", "h6")

	// Language class on fenced code blocks for highlight.js.
	p.AllowAttrs("class").Matching(regexp.MustCompile(`^language-[a-zA-Z0-9_+-]+$`)).
		OnElements("code")

	// Table cell alignment and ordered list start index.
	p.AllowAttrs("align").Matching(regexp.MustCompile(`^(left|center|right)$`)).
		OnElements("th", "td")
	p.AllowAttrs("start").Matching(regexp.MustCompile(`^[0-9]+$`)).
		OnElements("ol")

	// GFM task list checkboxes (read-only).
	p.AllowAttrs("type").Matching(regexp.MustCompile(`^checkbox$`)).OnElements("input")
	p.AllowAttrs("disabled", "checked").Matching(regexp.MustCompile(`^$|^(disabled|checked)$`)).OnElements("input")

	// Safe links only (http, https, mailto, and in-page #anchors).
	p.AllowStandardURLs()
	p.AllowURLSchemes("http", "https", "mailto")
	p.AllowAttrs("href").Matching(regexp.MustCompile(`^(https?://|mailto:|#)`)).OnElements("a")
	p.AllowAttrs("title").OnElements("a", "abbr")
	p.RequireNoFollowOnLinks(true)
	p.AddTargetBlankToFullyQualifiedLinks(true)

	return p
}

// renderMarkdown converts Markdown source to sanitized HTML safe for
// same-origin rendering on /p/{id}. External images and raw HTML are stripped.
func renderMarkdown(src string) template.HTML {
	var buf bytes.Buffer
	if err := mdEngine.Convert([]byte(src), &buf); err != nil {
		return template.HTML("<pre>" + template.HTMLEscapeString(src) + "</pre>")
	}
	clean := mdSanitizer.SanitizeBytes(buf.Bytes())
	return template.HTML(clean)
}

// isMarkdownPaste reports whether a paste's filename or content-type indicates Markdown.
func isMarkdownPaste(filename, contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	if ct == "text/markdown" || ct == "text/x-markdown" {
		return true
	}
	ext := strings.ToLower(filepath.Ext(filename))
	return ext == ".md" || ext == ".markdown"
}
