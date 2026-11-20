// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Stefanos Flokos

package diagram

import (
	"fmt"
	"html"
	"math"
	"slices"
	"strings"

	"github.com/steflokos/assess/internal/model"
	"github.com/steflokos/assess/internal/taxonomy/iso21434"
)

// The map is the architecture without the channels: the components with their interfaces and data, inside and
// outside the item boundary. It is quiet on purpose, so that the parts can be read. What moves between them is drawn
// one thing at a time: the map holds a hidden layer for the flow of every function and for every channel, and a page
// shows the one the reader picks. A layer numbers the elements that take part in the order they first do, draws an
// arrow for every transfer and names the data it handles. Everything else is dimmed.
//
// With the calculation the map shows the analysis too. Every part that is an asset carries the highest risk of its threat
// scenarios with the controls, so the quiet map is a map of the risk as well. And the easiest path of each threat
// scenario is a layer: the parts its steps are carried out on, numbered in the order of the attacker, with an arrow
// from each to the next, and the part the threat scenario is about as the goal.

// Layer is what a page can show on the map: the flow of one function, one channel, or the easiest path of one threat
// scenario.
type Layer struct {
	Key   string // fn:<id> for a function, ch:<id> for a channel, ts:<id> for a threat scenario
	Kind  string // function, channel or threat
	ID    string
	Name  string
	Parts []string // the elements that take part, in the order they first do
	Data  []string // the data it handles or carries
	Steps int      // the steps of a flow or a path, or the transfers over a channel
	Goal  string   // for a threat scenario: the element it is about
}

// Label is how a picker names the layer.
func (l Layer) Label() string {
	if l.Name != "" && l.Name != l.ID {
		return l.Name
	}
	return l.ID
}

// Layers lists the functions that have a flow and the channels, in the order they are written, and with an analysis the
// threat scenarios that have an easiest path.
func Layers(ws *model.Workspace, an *Analysis) []Layer {
	var out []Layer
	for i := range ws.Functions {
		f := &ws.Functions[i]
		if len(f.Flow) == 0 || f.Incomplete {
			continue
		}
		l := Layer{Key: "fn:" + f.ID, Kind: "function", ID: f.ID, Name: f.Name, Steps: len(f.Flow)}
		for _, st := range f.Flow {
			l.Parts = addAll(l.Parts, st.At...)
			l.Data = addAll(l.Data, st.Data...)
		}
		out = append(out, l)
	}
	hops := ws.Hops()
	for i := range ws.Channels {
		c := &ws.Channels[i]
		l := Layer{Key: "ch:" + c.ID, Kind: "channel", ID: c.ID, Name: c.Name, Parts: addAll(nil, c.Between...)}
		for _, h := range hops {
			if h.Channel == c.ID {
				l.Steps++
				l.Data = addAll(l.Data, h.Data...)
			}
		}
		for _, d := range ws.Data {
			if slices.Contains(d.Over, c.ID) {
				l.Data = addAll(l.Data, d.ID)
			}
		}
		out = append(out, l)
	}
	if an == nil {
		return out
	}
	for _, a := range an.Attacks {
		l := Layer{Key: "ts:" + a.Threat, Kind: "threat", ID: a.Threat, Name: a.Name, Steps: len(a.Steps), Goal: a.Goal}
		for _, s := range a.Steps {
			l.Parts = addAll(l.Parts, targetParts(ws, s.Target)...)
		}
		out = append(out, l)
	}
	return out
}

// targetParts is what a step on an element is drawn on: the element, or the ends of a channel, which the map does not
// draw.
func targetParts(ws *model.Workspace, target string) []string {
	for i := range ws.Channels {
		if ws.Channels[i].ID == target {
			return ws.Channels[i].Between
		}
	}
	if target == "" {
		return nil
	}
	return []string{target}
}

// addAll appends the ids that the list does not hold yet.
func addAll(list []string, ids ...string) []string {
	for _, id := range ids {
		if id != "" && !slices.Contains(list, id) {
			list = append(list, id)
		}
	}
	return list
}

// Map draws the map as an svg element for a page, which brings the style (CSS). an is the analysis that it shows, or nil
// for the architecture alone. It returns nil when no component is written.
func Map(ws *model.Workspace, an *Analysis) []byte {
	if len(ws.Components) == 0 {
		return nil
	}
	return []byte(newDrawing(ws, true, an).drawMap(Layers(ws, an)))
}

// MapFile is the map as a file of its own, with its style. A file shows no layer, since it has no script, but it shows
// the risk on the parts.
func MapFile(ws *model.Workspace, an *Analysis) []byte {
	if svg := Map(ws, an); svg != nil {
		return standalone(string(svg))
	}
	return nil
}

// mapRow is how wide a row of the map may get.
const mapRow = 1300.0

// packRows puts top-level components into rows of at most limit wide and gives each its x. rowW grows to the widest
// row.
func packRows(ns []*node, limit float64, rowW *float64) [][]*node {
	var rows [][]*node
	x := margin
	for _, n := range ns {
		if len(rows) == 0 || (x+n.w > limit+margin && x > margin) {
			rows = append(rows, nil)
			x = margin
		}
		n.x = x
		rows[len(rows)-1] = append(rows[len(rows)-1], n)
		x += n.w + gap
		*rowW = max(*rowW, x)
	}
	return rows
}

// layoutMap places the rows of the map: what is outside the item above, then the frame of the item with its rows.
func (d *drawing) layoutMap(outer, inner [][]*node) geometry {
	g := geometry{bandTop: map[int]float64{}, bandBottom: map[int]float64{}}
	y := ctxY
	for _, row := range outer {
		h := 0.0
		for _, n := range row {
			d.place(n, n.x, y)
			h = max(h, n.h)
		}
		y += h + gap
	}
	g.frameY = ctxY
	if len(outer) > 0 {
		g.frameY = y + 8
	}
	y = g.frameY + 34
	for _, row := range inner {
		h := 0.0
		for _, n := range row {
			d.place(n, n.x, y)
			h = max(h, n.h)
		}
		y += h + 34
	}
	g.frameBottom = y
	if len(inner) == 0 {
		g.frameBottom = y + 36
	}
	return g
}

// rect is where an element is drawn.
type rect struct{ x, y, w, h float64 }

func (r rect) mid() (float64, float64) { return r.x + r.w/2, r.y + r.h/2 }

func (r rect) holds(x, y float64) bool { return x > r.x && x < r.x+r.w && y > r.y && y < r.y+r.h }

// edge is where the line from the middle of r toward a point leaves r.
func (r rect) edge(px, py float64) (float64, float64) {
	cx, cy := r.mid()
	dx, dy := px-cx, py-cy
	t := math.Inf(1)
	if dx != 0 {
		t = min(t, r.w/2/math.Abs(dx))
	}
	if dy != 0 {
		t = min(t, r.h/2/math.Abs(dy))
	}
	if math.IsInf(t, 1) || t > 1 {
		return cx, cy
	}
	return cx + dx*t, cy + dy*t
}

// badge is where the number of an element goes: its top left corner, out of the way of its risk on the right.
func (r rect) badge() (float64, float64) {
	if r.h <= 20 { // an interface or a data element: at its left end
		return r.x, r.y + 2
	}
	return r.x + 2, r.y + 2
}

// rectOf is where an element was placed.
func (d *drawing) rectOf(id string) (rect, bool) {
	n := d.byID[id]
	if n == nil {
		return rect{}, false
	}
	switch n.kind {
	case "interface":
		return rect{n.x, n.y, chipWidth(n), 16}, true
	case "data":
		return rect{n.x, n.y, pillWidth(n), 16}, true
	}
	return rect{n.x, n.y, n.w, n.h}, true
}

func (d *drawing) drawMap(layers []Layer) string {
	var outer, inner []*node
	for _, t := range d.tops {
		if d.outside[t.id] {
			outer = append(outer, t)
		} else {
			inner = append(inner, t)
		}
	}
	limit := mapRow
	for _, n := range d.tops {
		limit = max(limit, n.w)
	}
	rowW := 0.0
	g := d.layoutMap(packRows(outer, limit, &rowW), packRows(inner, limit, &rowW))

	var b strings.Builder
	if len(outer) > 0 {
		fmt.Fprintf(&b, `<text class="cap" x="%.1f" y="%.1f">OUTSIDE THE ITEM</text>`+"\n", margin, ctxY-10)
	}
	frameX0, frameX1 := margin-14, max(rowW-gap+14, margin+200)
	fmt.Fprintf(&b, `<rect class="bnd" x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="10"/>`+"\n", frameX0, g.frameY, frameX1-frameX0, g.frameBottom-g.frameY)
	fmt.Fprintf(&b, `<text class="cap" x="%.1f" y="%.1f">ITEM BOUNDARY<tspan class="bnn" dx="8">%s</tspan></text>`+"\n", frameX0+12, g.frameY+18, html.EscapeString(d.itemName()))
	for _, n := range outer {
		d.mapNode(&b, n, false)
	}
	for _, n := range inner {
		d.mapNode(&b, n, false)
	}
	bottom := g.frameBottom + 26
	if len(d.loose) > 0 {
		fmt.Fprintf(&b, `<text class="cap" x="%.1f" y="%.1f">DATA THAT RESTS IN NO COMPONENT</text>`+"\n", margin, bottom+4)
		px := margin + 220
		for _, p := range d.loose {
			p.x, p.y = px, bottom-8
			d.mapPill(&b, p)
			px += pillWidth(p) + 8
		}
		bottom += 28
	}
	for _, l := range layers {
		d.mapLayer(&b, l)
	}
	legendW := mapLegend(&b, bottom+4, len(d.risk) > 0)
	width := max(rowW+margin, legendW+20)
	height := bottom + 36

	var out strings.Builder
	fmt.Fprintf(&out, `<svg class="am" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" role="img" aria-label="%s">`+"\n",
		width, height, width, height, html.EscapeString("The architecture of "+d.itemName()+": its components with their interfaces and data, inside and outside the item boundary"))
	out.WriteString(b.String())
	out.WriteString("</svg>")
	return out.String()
}

// elementClass is the classes of an element of the map: its kind, whether it is an asset, and for an interface its
// exposure.
func elementClass(n *node, nested bool) string {
	c := map[string]string{"component": "cp", "interface": "if", "data": "dt"}[n.kind]
	if nested && n.kind == "component" {
		c += " n"
	}
	if n.asset {
		c += " a"
	}
	if n.kind == "interface" {
		switch n.exposure {
		case iso21434.ExposureExternal:
			c += " ext"
		case iso21434.ExposureInternal:
			c += " int"
		}
	}
	return c
}

// elementTitle is the text shown when the pointer rests on an element.
func elementTitle(n *node) string {
	s := map[string]string{"component": "Component", "interface": "Interface", "data": "Data"}[n.kind] + " " + n.id
	if n.name != n.id {
		s += ": " + n.name
	}
	if n.kind == "interface" {
		switch n.exposure {
		case iso21434.ExposureExternal:
			s += "\nExternal interface"
		case iso21434.ExposureInternal:
			s += "\nInternal interface"
		default:
			s += "\nExposure not stated"
		}
		if n.entry {
			s += ", an entry point"
		}
	}
	if n.asset {
		s += "\nAn asset"
	} else {
		s += "\nNot an asset: context only"
	}
	return s
}

// riskPill writes the highest risk on an element in the colour of its value, when the element has one.
func (d *drawing) riskPill(b *strings.Builder, id string, x, y, w, h float64) {
	r, ok := d.risk[id]
	if !ok {
		return
	}
	fmt.Fprintf(b, `<g class="rk v%d"><title>Highest risk on %s: %d with the controls, %d before them (%s)</title><rect x="%.1f" y="%.1f" width="%.0f" height="%.0f" rx="%.0f"/><text x="%.1f" y="%.1f">%d</text></g>`,
		min(max(r.Residual, 0), 5), html.EscapeString(id), r.Residual, r.Base, html.EscapeString(r.Threat), x, y, w, h, h/2, x+w/2, y+h/2+3.2, r.Residual)
}

func (d *drawing) mapNode(b *strings.Builder, n *node, nested bool) {
	fmt.Fprintf(b, `<g class="el %s" data-kind="component" data-id="%s"><title>%s</title><rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="8"/><text class="nm" x="%.1f" y="%.1f">%s</text>`,
		elementClass(n, nested), html.EscapeString(n.id), html.EscapeString(elementTitle(n)), n.x, n.y, n.w, n.h, n.x+10, n.y+19, html.EscapeString(n.name))
	d.riskPill(b, n.id, n.x+n.w-28, n.y+8, 20, 14)
	b.WriteString("</g>\n")
	for _, r := range n.pills {
		for _, p := range r {
			d.mapPill(b, p)
		}
	}
	for _, c := range n.comps {
		d.mapNode(b, c, true)
	}
	for _, i := range n.ifaces {
		cw := chipWidth(i)
		fmt.Fprintf(b, `<g class="el %s" data-kind="interface" data-id="%s"><title>%s</title><rect x="%.1f" y="%.1f" width="%.1f" height="16" rx="4"/><text x="%.1f" y="%.1f" text-anchor="middle">%s</text>`,
			elementClass(i, true), html.EscapeString(i.id), html.EscapeString(elementTitle(i)), i.x, i.y, cw, i.x+(cw-i.extra)/2, i.y+11.5, html.EscapeString(i.id))
		d.riskPill(b, i.id, i.x+cw-19, i.y+2, 16, 12)
		if i.entry {
			fmt.Fprintf(b, `<circle class="epd" cx="%.1f" cy="%.1f" r="4.5"/>`, i.x+cw, i.y)
		}
		b.WriteString("</g>\n")
	}
}

func (d *drawing) mapPill(b *strings.Builder, p *node) {
	fmt.Fprintf(b, `<g class="el %s" data-kind="data" data-id="%s"><title>%s</title><rect x="%.1f" y="%.1f" width="%.1f" height="16" rx="8"/><text x="%.1f" y="%.1f">%s</text>`,
		elementClass(p, true), html.EscapeString(p.id), html.EscapeString(elementTitle(p)), p.x, p.y, pillWidth(p), p.x+8, p.y+11.5, html.EscapeString(p.id))
	d.riskPill(b, p.id, p.x+pillWidth(p)-19, p.y+2, 16, 12)
	b.WriteString("</g>\n")
}

// transferLine is one arrow of a layer: from an element to another, with what it carries.
type transferLine struct {
	from, to string
	next     bool // the next step is somewhere else, but the flow names no channel for it
	says     []string
	attack   bool // a move of an attacker, from the part of one step to the part of the next
}

// mapLayer draws the hidden layer of a function or a channel.
func (d *drawing) mapLayer(b *strings.Builder, l Layer) {
	var parts []string
	for _, id := range l.Parts {
		if _, ok := d.rectOf(id); ok {
			parts = append(parts, id)
		}
	}
	goal := ""
	if _, ok := d.rectOf(l.Goal); ok {
		goal = fmt.Sprintf(` data-goal="%s"`, html.EscapeString(l.Goal))
	}
	fmt.Fprintf(b, `<g class="rt" data-k="%s" data-kind="%s" data-label="%s" data-steps="%d" data-on="%s" data-data="%s"%s>`+"\n",
		html.EscapeString(l.Key), l.Kind, html.EscapeString(l.Label()), l.Steps, html.EscapeString(strings.Join(parts, " ")), html.EscapeString(strings.Join(l.Data, " ")), goal)
	switch l.Kind {
	case "function":
		d.flowLines(b, l)
	case "threat":
		d.attackLines(b, l, parts)
	default:
		d.channelLines(b, l, parts)
	}
	b.WriteString("</g>\n")
}

// flowLines draws the transfers of a function and numbers its elements in the order they first take part.
func (d *drawing) flowLines(b *strings.Builder, l Layer) {
	var f *model.Function
	for i := range d.ws.Functions {
		if d.ws.Functions[i].ID == l.ID {
			f = &d.ws.Functions[i]
		}
	}
	if f == nil {
		return
	}
	var lines []*transferLine
	find := func(from, to string, next bool) *transferLine {
		for _, t := range lines {
			if t.from == from && t.to == to && t.next == next {
				return t
			}
		}
		t := &transferLine{from: from, to: to, next: next}
		lines = append(lines, t)
		return t
	}
	steps := map[string][]int{} // the steps each element takes part in
	for n, st := range f.Flow {
		for _, at := range st.At {
			steps[at] = append(steps[at], n+1)
		}
		if n+1 >= len(f.Flow) {
			continue
		}
		next := f.Flow[n+1].At
		switch {
		case len(st.Over) == 1:
			for _, a := range st.At {
				for _, z := range next {
					if a != z {
						t := find(a, z, false)
						t.says = append(t.says, fmt.Sprintf("Step %d over %s: %s", n+1, st.Over[0], st.Step))
					}
				}
			}
		case len(st.Over) == 0 && !sameSet(st.At, next):
			if len(st.At) > 0 && len(next) > 0 && st.At[0] != next[0] {
				t := find(st.At[0], next[0], true)
				t.says = append(t.says, fmt.Sprintf("Step %d, then step %d (the flow names no channel): %s", n+1, n+2, st.Step))
			}
		}
	}
	for _, t := range lines {
		d.transfer(b, t)
	}
	for k, id := range l.Parts {
		r, ok := d.rectOf(id)
		if !ok {
			continue
		}
		x, y := r.badge()
		nums := make([]string, len(steps[id]))
		for i, s := range steps[id] {
			nums[i] = fmt.Sprint(s)
		}
		fmt.Fprintf(b, `<g class="bdg" transform="translate(%.1f,%.1f)"><title>%s takes part in step %s</title><circle r="8.5"/><text y="3.5" text-anchor="middle">%d</text></g>`+"\n",
			x, y, html.EscapeString(id), strings.Join(nums, ", "), k+1)
	}
}

// attackLines draws the easiest path of a threat scenario: the parts its steps are carried out on, numbered in the order
// of the attacker, an arrow from the part of each step to the part of the next, and a dashed arrow from the last one
// to the part the threat scenario is about, when that is another one.
func (d *drawing) attackLines(b *strings.Builder, l Layer, parts []string) {
	a, ok := d.attacks[l.ID]
	if !ok {
		return
	}
	var lines []*transferLine
	find := func(from, to string, next bool) *transferLine {
		for _, t := range lines {
			if t.from == from && t.to == to && t.next == next {
				return t
			}
		}
		t := &transferLine{from: from, to: to, next: next, attack: true}
		lines = append(lines, t)
		return t
	}
	steps := map[string][]string{} // the steps on each part, for the tooltip of its number
	var prev []string
	for i, s := range a.Steps {
		var here []string
		for _, id := range targetParts(d.ws, s.Target) {
			if _, ok := d.rectOf(id); ok {
				here = append(here, id)
			}
		}
		for _, id := range here {
			steps[id] = append(steps[id], fmt.Sprintf("step %d, %s", i+1, s.Name))
		}
		if len(here) == 0 {
			continue
		}
		if len(prev) > 0 && !sameSet(prev, here) {
			t := find(prev[0], here[0], false)
			t.says = append(t.says, fmt.Sprintf("Step %d of the attack: %s", i+1, s.Name))
		}
		prev = here
	}
	if _, ok := d.rectOf(a.Goal); ok && len(prev) > 0 && !slices.Contains(prev, a.Goal) {
		t := find(prev[0], a.Goal, true)
		t.says = append(t.says, "The path reaches "+a.Goal+", what the threat scenario is about")
	}
	for _, t := range lines {
		d.transfer(b, t)
	}
	for k, id := range parts {
		r, _ := d.rectOf(id)
		x, y := r.badge()
		fmt.Fprintf(b, `<g class="bdg atk" transform="translate(%.1f,%.1f)"><title>%s: %s</title><circle r="8.5"/><text y="3.5" text-anchor="middle">%d</text></g>`+"\n",
			x, y, html.EscapeString(id), html.EscapeString(strings.Join(steps[id], "; ")), k+1)
	}
}

// sameSet says whether two lists of ids hold the same ids.
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// transfer draws one arrow between two elements, bent a little to the left of its way so that the arrows of the two
// ways between the same elements do not lie on each other.
func (d *drawing) transfer(b *strings.Builder, t *transferLine) {
	ra, okA := d.rectOf(t.from)
	rz, okZ := d.rectOf(t.to)
	if !okA || !okZ {
		return
	}
	ax, ay := ra.mid()
	zx, zy := rz.mid()
	// an element inside the other one: the arrow starts or ends at the corner of the outer one
	switch {
	case ra.holds(zx, zy):
		ax, ay = ra.badge()
		zx, zy = rz.edge(ax, ay)
	case rz.holds(ax, ay):
		zx, zy = rz.badge()
		ax, ay = ra.edge(zx, zy)
	default:
		ax, ay = ra.edge(zx, zy)
		zx, zy = rz.edge(ax, ay)
	}
	cls := "ar"
	if t.next {
		cls += " nx"
	}
	if t.attack {
		cls += " atk"
	}
	fmt.Fprintf(b, `<g><title>%s</title>`, html.EscapeString(strings.Join(t.says, "\n")))
	arrow(b, ax, ay, zx, zy, 1, cls, true)
	b.WriteString("</g>\n")
}

// arrow draws a line from one point to another as a gentle curve, with a head at its end when head is set.
func arrow(b *strings.Builder, ax, ay, zx, zy, bend float64, cls string, head bool) {
	dx, dy := zx-ax, zy-ay
	length := math.Hypot(dx, dy)
	if length < 1 {
		return
	}
	k := min(36, length*0.12) * bend
	qx, qy := (ax+zx)/2-dy/length*k, (ay+zy)/2+dx/length*k
	ex, ey := zx, zy
	tx, ty := zx-qx, zy-qy
	tl := math.Hypot(tx, ty)
	if head && tl > 0 {
		ex, ey = zx-tx/tl*6, zy-ty/tl*6
	}
	fmt.Fprintf(b, `<path class="%s" d="M%.1f %.1fQ%.1f %.1f %.1f %.1f"/>`, cls, ax, ay, qx, qy, ex, ey)
	if head && tl > 0 {
		ux, uy := tx/tl, ty/tl
		hc := "ah"
		if strings.Contains(cls, "atk") {
			hc += " atk"
		}
		fmt.Fprintf(b, `<path class="%s" d="M%.1f %.1fL%.1f %.1fL%.1f %.1fz"/>`, hc, zx, zy, zx-ux*8-uy*4, zy-uy*8+ux*4, zx-ux*8+uy*4, zy-uy*8-ux*4)
	}
}

// channelLines draws a channel: a line between its two ends, or a line from each end to a hub for a bus. A head
// shows where a transfer of a function flow arrives.
func (d *drawing) channelLines(b *strings.Builder, l Layer, ends []string) {
	arrives := map[string]bool{}
	for _, h := range d.ws.Hops() {
		if h.Channel == l.ID {
			for _, e := range h.ToEnds {
				arrives[e] = true
			}
		}
	}
	if len(ends) == 2 {
		ra, _ := d.rectOf(ends[0])
		rz, _ := d.rectOf(ends[1])
		ax, ay := ra.mid()
		zx, zy := rz.mid()
		ax, ay = ra.edge(zx, zy)
		zx, zy = rz.edge(ax, ay)
		fmt.Fprintf(b, `<g><title>%s connects %s and %s</title>`, html.EscapeString(l.ID), html.EscapeString(ends[0]), html.EscapeString(ends[1]))
		arrow(b, ax, ay, zx, zy, 0, "ar", arrives[ends[1]])
		if arrives[ends[0]] {
			arrow(b, zx, zy, ax, ay, 0, "ar", true)
		}
		b.WriteString("</g>\n")
		return
	}
	if len(ends) < 2 {
		return
	}
	hx, hy := 0.0, 0.0
	for _, id := range ends {
		r, _ := d.rectOf(id)
		x, y := r.mid()
		hx, hy = hx+x/float64(len(ends)), hy+y/float64(len(ends))
	}
	fmt.Fprintf(b, `<g><title>%s connects %s</title>`, html.EscapeString(l.ID), html.EscapeString(strings.Join(ends, ", ")))
	for _, id := range ends {
		r, _ := d.rectOf(id)
		zx, zy := r.edge(hx, hy)
		arrow(b, hx, hy, zx, zy, 0, "ar", arrives[id])
	}
	fmt.Fprintf(b, `<circle class="hub" cx="%.1f" cy="%.1f" r="4.5"/></g>`+"\n", hx, hy)
}

// mapLegend draws what the fills and the marks of the map mean, from y, and returns how wide it is. risk says that the
// map shows the risk on the parts.
func mapLegend(b *strings.Builder, y float64, risk bool) float64 {
	x := margin
	b.WriteString(`<g class="key">`)
	item := func(class string, rx float64, label string) {
		fmt.Fprintf(b, `<g class="el %s"><rect x="%.1f" y="%.1f" width="18" height="12" rx="%.0f"/></g><text x="%.1f" y="%.1f">%s</text>`, class, x, y, rx, x+24, y+10, label)
		x += 24 + textWidth(label, 10) + 20
	}
	item("cp a", 3, "component that is an asset")
	item("cp", 3, "not an asset, context only")
	item("if ext a", 3, "external interface")
	item("if int a", 3, "internal interface")
	item("if a", 3, "exposure not stated")
	fmt.Fprintf(b, `<circle class="epd" cx="%.1f" cy="%.1f" r="4.5"/><text x="%.1f" y="%.1f">entry point</text>`, x+6, y+6, x+16, y+10)
	x += 16 + textWidth("entry point", 10) + 20
	item("dt a", 6, "data")
	if risk {
		fmt.Fprintf(b, `<g class="rk v4"><rect x="%.1f" y="%.1f" width="16" height="12" rx="6"/><text x="%.1f" y="%.1f">4</text></g><text x="%.1f" y="%.1f">highest risk on the part, with the controls</text>`, x, y, x+8, y+9.2, x+22, y+10)
		x += 22 + textWidth("highest risk on the part, with the controls", 10) + 20
	}
	b.WriteString("</g>\n")
	return x
}

// newDrawing reads the architecture of a workspace and works out what is outside the item and how big everything is.
// With wrap the components inside a component go in rows, as on the map. an is what the map shows of the analysis, or
// nil.
func newDrawing(ws *model.Workspace, wrap bool, an *Analysis) *drawing {
	d := &drawing{ws: ws, byID: map[string]*node{}, outside: map[string]bool{}, side: map[string]string{},
		anchors: map[string]anchor{}, row: map[string]int{}, wrap: wrap, risk: map[string]PartRisk{}, attacks: map[string]Attack{}}
	d.build()
	d.classify()
	if an != nil {
		for _, a := range an.Attacks {
			d.attacks[a.Threat] = a
		}
		for id, r := range an.Risk {
			if n := d.byID[id]; n != nil {
				d.risk[id] = r
				n.extra = 20 // room for the risk at the right end of an interface or of data
				if n.kind == "component" {
					n.extra = 28
				}
			}
		}
	}
	for _, t := range d.tops {
		d.size(t)
	}
	return d
}
