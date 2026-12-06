// SPDX-License-Identifier: AGPL-3.0-only

package zine

import (
	"html"
	"strings"
)

// RenderGemtextHTML converts Gemtext to safe static HTML with full escaping,
// strict URL scheme filtering, and zero JavaScript.
func RenderGemtextHTML(src string) string {
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var out strings.Builder
	inPre := false
	inList := false

	closeList := func() {
		if inList {
			out.WriteString("</ul>\n")
			inList = false
		}
	}

	for _, line := range lines {
		if strings.HasPrefix(line, "```") {
			closeList()
			if !inPre {
				out.WriteString("<pre><code>")
				inPre = true
			} else {
				out.WriteString("</code></pre>\n")
				inPre = false
			}
			continue
		}
		if inPre {
			out.WriteString(html.EscapeString(line))
			out.WriteByte('\n')
			continue
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			closeList()
			continue
		}

		switch {
		case strings.HasPrefix(line, "### "):
			closeList()
			out.WriteString("<h4>")
			out.WriteString(html.EscapeString(strings.TrimSpace(line[4:])))
			out.WriteString("</h4>\n")
		case strings.HasPrefix(line, "## "):
			closeList()
			out.WriteString("<h3>")
			out.WriteString(html.EscapeString(strings.TrimSpace(line[3:])))
			out.WriteString("</h3>\n")
		case strings.HasPrefix(line, "# "):
			closeList()
			out.WriteString("<h2>")
			out.WriteString(html.EscapeString(strings.TrimSpace(line[2:])))
			out.WriteString("</h2>\n")
		case strings.HasPrefix(line, "* "):
			if !inList {
				out.WriteString("<ul>\n")
				inList = true
			}
			out.WriteString("<li>")
			out.WriteString(html.EscapeString(strings.TrimSpace(line[2:])))
			out.WriteString("</li>\n")
		case strings.HasPrefix(line, ">"):
			closeList()
			out.WriteString("<blockquote>")
			out.WriteString(html.EscapeString(strings.TrimSpace(strings.TrimPrefix(line[1:], " "))))
			out.WriteString("</blockquote>\n")
		case strings.HasPrefix(line, "=>"):
			closeList()
			rest := strings.TrimSpace(line[2:])
			if rest == "" {
				continue
			}
			fields := strings.Fields(rest)
			target := fields[0]
			label := target
			if len(fields) > 1 {
				label = strings.TrimSpace(strings.TrimPrefix(rest, target))
			}
			if isSafeLinkScheme(target) {
				out.WriteString(`<p class="gem-link"><a href="`)
				out.WriteString(html.EscapeString(target))
				out.WriteString(`" rel="noopener noreferrer nofollow">`)
				out.WriteString(html.EscapeString(label))
				out.WriteString("</a></p>\n")
			} else {
				out.WriteString(`<p class="gem-link-blocked">`)
				out.WriteString(html.EscapeString(label))
				out.WriteString(" [blocked link scheme]</p>\n")
			}
		default:
			closeList()
			out.WriteString("<p>")
			out.WriteString(html.EscapeString(line))
			out.WriteString("</p>\n")
		}
	}
	closeList()
	if inPre {
		out.WriteString("</code></pre>\n")
	}
	return out.String()
}

func isSafeLinkScheme(u string) bool {
	lu := strings.ToLower(strings.TrimSpace(u))
	if strings.HasPrefix(lu, "/") && !strings.HasPrefix(lu, "//") {
		return true
	}
	for _, prefix := range []string{"https://", "http://", "gemini://", URIScheme} {
		if strings.HasPrefix(lu, prefix) {
			return true
		}
	}
	return false
}
