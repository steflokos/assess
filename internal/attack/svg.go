// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Stefanos Flokos

package attack

import (
	"fmt"
	"html"
	"strings"

	"github.com/steflokos/assess/internal/theme"
)

// The picture speaks the language of the rest of assess. A box is a card of the web interface: the icon and the name of its kind
// above its own name, in the colour of the kind. A threat scenario is in the danger colour, an attack step in the info colour and
// a control in the success colour, and an all of in the warning colour. The brand colours belong to the easiest path alone: it
// runs in the gradient of the logo, from blue on the left to cyan at the goal, and its boxes have the soft accent fill.

// palette is which colour of the theme each custom property of the picture takes. A page sets the properties from its theme
// (Theme does that); a file that stands alone falls back to the light colours.
var palette = [][2]string{
	{"ink", "fg"}, {"muted", "muted"}, {"box", "surface"}, {"raised", "raised"}, {"line", "line-2"},
	{"ts", "danger"}, {"as", "info"}, {"c", "success"}, {"all", "warning"},
	{"hl-a", "accent"}, {"hl-b", "info"}, {"hl-bg", "accent-soft"},
	{"l1", "ok-bg"}, {"l1t", "ok-fg"}, {"l2", "yl-bg"}, {"l2t", "yl-fg"}, {"l3", "or-bg"}, {"l3t", "or-fg"}, {"l4", "rd-bg"}, {"l4t", "rd-fg"},
}

// colours fills the names in braces of a style with the custom properties of the picture, each with its light fallback.
func colours(prefix, css string) string {
	for _, p := range palette {
		css = strings.ReplaceAll(css, "{"+p[0]+"}", "var(--"+prefix+"-"+p[0]+","+theme.Light(p[1])+")")
	}
	return css
}

// themeOf maps the custom properties of a picture to the palette of a page that has a light and a dark theme.
func themeOf(prefix string) string {
	var b strings.Builder
	b.WriteString(":root{")
	for _, p := range palette {
		fmt.Fprintf(&b, "--%s-%s:var(--%s);", prefix, p[0], p[1])
	}
	b.WriteString("}")
	return b.String()
}

// CSS is the style of the picture. The svg element says which easiest path is shown: hl-r for the path with the controls, hl-b
// for the one before them.
var CSS = colours("ag", `.ag{display:block;font-family:var(--sans,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif)}
.ag text{fill:{ink}}
.ag .n>rect{fill:{box};stroke:{line};stroke-width:1.2}
.ag .hd{font-size:9.5px;font-weight:700;letter-spacing:.07em}
.ag .tt{font-size:12px}
.ag .ic{fill:none;stroke-width:2.2;stroke-linecap:round;stroke-linejoin:round}
.ag .t .hd{fill:{ts}}.ag .t .ic{stroke:{ts}}
.ag .s .hd{fill:{as}}.ag .s .ic{stroke:{as}}
.ag .c .hd{fill:{c}}.ag .c .ic{stroke:{c}}
.ag .root>rect{stroke:{ts};stroke-width:1.6}
.ag .x{opacity:.55}.ag .x>rect{stroke-dasharray:4 3}
.ag .g>rect{fill:{raised};stroke:{line}}
.ag .g text{font-size:10px;font-weight:650;fill:{muted}}
.ag .g.all>rect{stroke:{all}}.ag .g.all text{fill:{all}}
.ag .e{fill:none;stroke:{line};stroke-width:1.3}
.ag .h{fill:{line}}
.ag .p0{stop-color:{hl-a}}.ag .p1{stop-color:{hl-b}}
.ag .pr,.ag .pb{display:none}
.ag.hl-r .pr,.ag.hl-b .pb{display:inline}
.ag .pe{fill:none;stroke-width:2.4;stroke-linecap:round}
.ag .po{fill:none;stroke-width:2}
.ag .pe,.ag .po,.ag .ph{pointer-events:none}
.ag.hl-r .or>rect,.ag.hl-b .ob>rect{fill:{hl-bg}}
.ag a,.ag [data-id]{cursor:pointer}
.ag a:hover>.n>rect,.ag .n[data-id]:hover>rect{stroke-width:2.2}
.ag .key text{font-size:11px;fill:{muted}}
.ag .lv text{font-size:9.5px;font-weight:700;text-anchor:middle}
.ag .lv-Very-Low rect,.ag .lv-Negligible rect{fill:{l1}}.ag .lv-Very-Low text,.ag .lv-Negligible text{fill:{l1t}}
.ag .lv-Low rect{fill:{l2}}.ag .lv-Low text{fill:{l2t}}
.ag .lv-Medium rect{fill:{l3}}.ag .lv-Medium text{fill:{l3t}}
.ag .lv-High rect,.ag .lv-Very-High rect{fill:{l4}}.ag .lv-High text,.ag .lv-Very-High text{fill:{l4t}}
.ag .fd>rect{stroke-dasharray:5 3}
.ag .fo{font-size:10.5px;font-style:italic;fill:{muted}}
.ag .sig text{font-size:11px;font-weight:650;fill:{muted}}`)

// Theme sets the colours of the picture from the palette of a page that has a light and a dark theme.
var Theme = themeOf("ag")

// icons are the icons of the kinds, as the web interface draws them (internal/server/ui/icons.js): lines on a grid of 24 by 24.
var icons = map[Kind][]string{
	KThreat:  {"M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z", "M12 12h.01"},
	KStep:    {"M12 3l9 5-9 5-9-5 9-5z", "M3 13l9 5 9-5", "M3 17.5l9 5 9-5"},
	KControl: {"M6 11h12v9H6z", "M8 11V8a4 4 0 0 1 8 0v3", "M12 15v2"},
}

// icon draws the icon of a kind with its top left corner at (x, y), the given size.
func icon(b *strings.Builder, kind Kind, x, y, size float64) {
	fmt.Fprintf(b, `<g class="ic" transform="translate(%.1f,%.1f) scale(%.3f)">`, x, y, size/24)
	for _, d := range icons[kind] {
		fmt.Fprintf(b, `<path d="%s"/>`, d)
	}
	b.WriteString("</g>")
}

// Links says where a node links to, or "" when it does not. The report links a step to its row when the page has that
// part. A file that stands alone has no links.
type Links func(kind Kind, id string) string

const (
	legendHeight = 58.0
	legendWidth  = 880.0
	signHeight   = 30.0
)

// SVG writes the picture as an inline <svg> element that shows the easiest path with the controls. A page can show the
// one before the controls by changing the class hl-r of the element to hl-b. With legend the key is drawn under the
// picture. Every box carries its kind and id in data attributes, for a page that opens a record on a click.
func (p *Picture) SVG(label string, legend bool, links Links) string {
	return p.draw(label, legend, false, links)
}

func (p *Picture) draw(label string, legend, sign bool, links Links) string {
	var b strings.Builder
	w, h := p.W, p.H
	if legend {
		w, h = max(w, legendWidth), h+legendHeight
	}
	if sign {
		h += signHeight
	}
	// the gradient of the path is named after the threat scenario, so that every picture of a page has its own
	gid := "agp"
	if len(p.Boxes) > 0 {
		gid += "-" + p.Boxes[0].ID
	}
	hidden := ""
	if p.Focused {
		gid += "-focus"
		hidden = fmt.Sprintf(` data-hidden="%d"`, p.Hidden)
	}
	fmt.Fprintf(&b, `<svg class="ag hl-r" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" role="img" aria-label="%s"%s>`,
		w, h, w, h, html.EscapeString(label), hidden)
	fmt.Fprintf(&b, "\n"+`<defs><linearGradient id="%s" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="%.0f" y2="0"><stop offset="0" class="p0"/><stop offset="1" class="p1"/></linearGradient></defs>`+"\n",
		html.EscapeString(gid), max(p.W, 1))
	for _, l := range p.Lines {
		fmt.Fprintf(&b, `<path class="e" d="%s"/><path class="h" d="%s"/>`+"\n", l.path(), l.head())
	}
	// the easiest paths, drawn again over the lines in the gradient, each shown by its class of the svg
	for _, which := range []string{"pr", "pb"} {
		fmt.Fprintf(&b, `<g class="%s">`, which)
		for _, l := range p.Lines {
			if (which == "pr" && l.Resid) || (which == "pb" && l.Base) {
				fmt.Fprintf(&b, `<path class="pe" stroke="url(#%s)" d="%s"/><path class="ph" fill="url(#%s)" d="%s"/>`, gid, l.path(), gid, l.head())
			}
		}
		b.WriteString("</g>\n")
	}
	for _, bx := range p.Boxes {
		box(&b, bx, links)
	}
	for _, which := range []string{"pr", "pb"} {
		fmt.Fprintf(&b, `<g class="%s">`, which)
		for _, bx := range p.Boxes {
			if (which == "pr" && bx.Resid) || (which == "pb" && bx.Base) {
				rx := 8.0
				if bx.Kind == KAny || bx.Kind == KAll {
					rx = bx.H / 2
				}
				fmt.Fprintf(&b, `<rect class="po" stroke="url(#%s)" x="%.1f" y="%.1f" width="%.0f" height="%.0f" rx="%.0f"/>`, gid, bx.X, bx.Y, bx.W, bx.H, rx)
			}
		}
		b.WriteString("</g>\n")
	}
	if legend {
		legendRows(&b, margin, p.H+10, gid)
	}
	if sign {
		signature(&b, w, h)
	}
	b.WriteString("</svg>")
	return b.String()
}

// pathClass is the classes of something on the easiest path before the controls (ob) or with them (or).
func pathClass(base, resid bool) string {
	s := ""
	if base {
		s += " ob"
	}
	if resid {
		s += " or"
	}
	return s
}

// box draws a box where the layout put it. A box has no transform, so that the gradient of the path, which is laid over the
// whole picture, meets it at its own place.
func box(b *strings.Builder, bx Box, links Links) {
	path := pathClass(bx.Base, bx.Resid)
	if bx.Kind == KAny || bx.Kind == KAll {
		fmt.Fprintf(b, `<g class="g %s%s"><title>%s</title><rect x="%.1f" y="%.1f" width="%.0f" height="%.0f" rx="%.0f"/><text x="%.1f" y="%.1f" text-anchor="middle">%s</text></g>`+"\n",
			bx.Kind, path, gateTitle[bx.Kind], bx.X, bx.Y, bx.W, bx.H, bx.H/2, bx.X+bx.W/2, bx.Y+bx.H/2+3.5, bx.Lines[0])
		return
	}
	class := map[Kind]string{KThreat: "t", KStep: "s", KControl: "c"}[bx.Kind]
	if bx.Root {
		class += " root"
	}
	if bx.Excluded {
		class += " x"
	}
	if bx.Folded > 0 {
		class += " fd"
	}
	href := ""
	if links != nil && bx.ID != "" {
		href = links(bx.Kind, bx.ID)
	}
	if href != "" {
		fmt.Fprintf(b, `<a href="%s">`, html.EscapeString(href))
	}
	fmt.Fprintf(b, `<g class="n %s%s" data-kind="%s" data-id="%s">`, class, path, bx.Kind, html.EscapeString(bx.ID))
	fmt.Fprintf(b, "<title>%s</title>", html.EscapeString(tooltip(bx)))
	fmt.Fprintf(b, `<rect x="%.1f" y="%.1f" width="%.0f" height="%.0f" rx="8"/>`, bx.X, bx.Y, bx.W, bx.H)
	icon(b, bx.Kind, bx.X+10, bx.Y+6, 12)
	fmt.Fprintf(b, `<text class="hd" x="%.1f" y="%.1f">%s</text><text class="tt">`, bx.X+27, bx.Y+headY, html.EscapeString(strings.ToUpper(bx.Head)))
	for i, l := range bx.Lines {
		fmt.Fprintf(b, `<tspan x="%.1f" y="%.1f">%s</tspan>`, bx.X+10, bx.Y+nameY+lineH*float64(i), html.EscapeString(l))
	}
	b.WriteString("</text>")
	if bx.Level != "" { // the feasibility of the step on its own, in the colour of its level
		w := float64(len(bx.Level))*5.6 + 12
		fmt.Fprintf(b, `<g class="lv lv-%s"><rect x="%.1f" y="%.1f" width="%.1f" height="14" rx="7"/><text x="%.1f" y="%.1f">%s</text></g>`,
			strings.ReplaceAll(bx.Level, " ", "-"), bx.X+bx.W-8-w, bx.Y+6, w, bx.X+bx.W-8-w/2, bx.Y+16, html.EscapeString(bx.Level))
	}
	if bx.Folded > 0 {
		fmt.Fprintf(b, `<text class="fo" x="%.1f" y="%.1f">+%d more behind it</text>`, bx.X+10, bx.Y+nameY+lineH*float64(len(bx.Lines)), bx.Folded)
	}
	b.WriteString("</g>")
	if href != "" {
		b.WriteString("</a>")
	}
	b.WriteString("\n")
}

// gateTitle is what an operator means, for the tooltip.
var gateTitle = map[Kind]string{KAny: "any of: one of the boxes that point into it is enough", KAll: "all of: every box that points into it is needed"}

// tooltip is the text shown when the pointer rests on a box: what it is, its id and name, and what is special about it.
func tooltip(bx Box) string {
	s := heads[bx.Kind] + " " + bx.ID
	if bx.Name != "" {
		s += ": " + bx.Name
	}
	if bx.Level != "" {
		s += fmt.Sprintf("\nAttack feasibility of this step on its own: %s (%d points).", bx.Level, bx.Points)
	}
	if bx.Folded > 0 {
		s += fmt.Sprintf("\nIt hides %d more steps and controls behind it. Show everything to see them.", bx.Folded)
	}
	switch {
	case bx.Base && bx.Resid:
		s += "\nOn the easiest path, before the controls and with them."
	case bx.Base:
		s += "\nOn the easiest path before the controls."
	case bx.Resid:
		s += "\nOn the easiest path with the controls."
	}
	if bx.Excluded {
		s += "\nThe policy leaves this control out of the result."
	}
	return s
}

// legendRows draws what the kinds, the operators and the path stand for, in two rows from (x, y).
func legendRows(b *strings.Builder, x0, y float64, gid string) {
	b.WriteString(`<g class="key">`)
	row := func(items ...func(x float64) float64) {
		x := x0
		for _, it := range items {
			x += it(x)
		}
	}
	text := func(y float64, label string) func(float64) float64 {
		return func(x float64) float64 {
			fmt.Fprintf(b, `<text x="%.0f" y="%.0f">%s</text>`, x, y+12, html.EscapeString(label))
			return float64(len(label))*6.1 + 22
		}
	}
	kind := func(y float64, k Kind, class string) func(float64) float64 {
		return func(x float64) float64 {
			fmt.Fprintf(b, `<g class="n %s"><rect x="%.0f" y="%.0f" width="28" height="16" rx="5"/>`, class, x, y)
			icon(b, k, x+8, y+2, 12)
			b.WriteString("</g>")
			return 34
		}
	}
	gate := func(y float64, k Kind, word string) func(float64) float64 {
		return func(x float64) float64 {
			fmt.Fprintf(b, `<g class="g %s"><rect x="%.0f" y="%.0f" width="%.0f" height="16" rx="8"/><text x="%.0f" y="%.1f" text-anchor="middle">%s</text></g>`, k, x, y, gateW, x+gateW/2, y+11.5, word)
			return gateW + 6
		}
	}
	path := func(y float64) func(float64) float64 {
		return func(x float64) float64 {
			fmt.Fprintf(b, `<defs><linearGradient id="%s-key" gradientUnits="userSpaceOnUse" x1="%.0f" y1="0" x2="%.0f" y2="0"><stop offset="0" class="p0"/><stop offset="1" class="p1"/></linearGradient></defs>`, html.EscapeString(gid), x, x+34)
			fmt.Fprintf(b, `<path class="pe" stroke="url(#%s-key)" d="M%.0f %.0fH%.0f"/><path class="ph" fill="url(#%s-key)" d="M%.0f %.1fL%.0f %.0fL%.0f %.1fz"/>`,
				html.EscapeString(gid), x, y+8, x+27, html.EscapeString(gid), x+27, y+4.2, x+34, y+8, x+27, y+11.8)
			return 40
		}
	}
	row(kind(y, KThreat, "t"), text(y, "threat scenario, the goal"), kind(y, KStep, "s"), text(y, "attack step"), kind(y, KControl, "c"), text(y, "control: defeat it, or take a way around it"),
		path(y), text(y, "easiest path"))
	y += 24
	level := func(y float64) func(float64) float64 {
		return func(x float64) float64 {
			fmt.Fprintf(b, `<g class="lv lv-Low"><rect x="%.0f" y="%.0f" width="34" height="14" rx="7"/><text x="%.0f" y="%.0f">Low</text></g>`, x, y+1, x+17, y+11)
			return 40
		}
	}
	row(gate(y, KAny, "any of"), text(y, "one box that points into it is enough"), gate(y, KAll, "all of"), text(y, "every box that points into it is needed"),
		level(y), text(y, "feasibility of a step on its own"))
	b.WriteString("</g>\n")
}

// signature puts the logo and the name of assess in the bottom right corner of a picture that stands alone.
func signature(b *strings.Builder, w, h float64) {
	fmt.Fprintf(b, `<g class="sig">%s<text x="%.1f" y="%.1f" text-anchor="end">assess</text></g>`,
		theme.LogoMark(w-margin-58, h-24, 16, "assess-logo"), w-margin, h-12)
}

// Legend is the key of the pictures as an element of its own, for a page that shows the key once.
func Legend() string {
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="ag hl-r" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" role="img" aria-label="What the colours, the operators and the path of the attack trees mean">`+"\n",
		legendWidth, legendHeight-8, legendWidth, legendHeight-8)
	legendRows(&b, 1, 2, "agp-legend")
	b.WriteString("</svg>")
	return b.String()
}

// Standalone is the picture as a file of its own: with the style, a white background, the key, the logo and no links.
func (p *Picture) Standalone(label string) string {
	svg := p.draw(label, true, true, nil)
	i := strings.Index(svg, ">") + 1
	return svg[:i] + "\n<style>" + CSS + "</style>\n" + `<rect class="bg" width="100%" height="100%" fill="#ffffff"/>` + svg[i:]
}

// path is the line as an SVG path: a curve with a level start and end between each two places it passes. The last
// piece stops short of the box, where the arrow head is.
func (l Line) path() string {
	var b strings.Builder
	fmt.Fprintf(&b, "M%.1f %.1f", l.Pts[0].X, l.Pts[0].Y)
	for i := 1; i < len(l.Pts); i++ {
		a, z := l.Pts[i-1], l.Pts[i]
		if i == len(l.Pts)-1 {
			z.X -= 6
		}
		if a.Y == z.Y {
			fmt.Fprintf(&b, " H%.1f", z.X)
			continue
		}
		mid := a.X + (z.X-a.X)/2
		fmt.Fprintf(&b, " C%.1f %.1f %.1f %.1f %.1f %.1f", mid, a.Y, mid, z.Y, z.X, z.Y)
	}
	return b.String()
}

// head is the arrow head at the end of the line, pointing right into the box.
func (l Line) head() string {
	end := l.Pts[len(l.Pts)-1]
	return fmt.Sprintf("M%.1f %.1fL%.1f %.1fL%.1f %.1fz", end.X-7, end.Y-3.8, end.X, end.Y, end.X-7, end.Y+3.8)
}
