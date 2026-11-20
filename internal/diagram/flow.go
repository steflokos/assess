// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Stefanos Flokos

package diagram

import (
	"fmt"
	"html"
	"slices"
	"strings"

	"github.com/steflokos/assess/internal/model"
)

// The flow chart of a function reads from the top down, one row for each step. The elements the flow passes are the
// columns, in the order they first take part, and those that sit in the same top-level component stand together
// under its name. A step that sends over a channel is an arrow to the element where the next step is, which is where
// the data arrives. A step that stays where it is, is a note on its element. A dashed arrow is a step that sends over
// several channels, or the last step, which has no receiver in the flow.

const (
	fColW   = 152.0 // a column
	fColGap = 14.0
	fMargin = 16.0
	fHead   = 46.0 // the box of an element
	fGroup  = 20.0 // the name of the component above a group of columns
	fArrow  = 56.0 // a row with an arrow
	fNote   = 50.0 // a row with a note
	fChar   = 6.2  // the width of a letter at 11.5 px
)

// Flow draws the flow of a function as an svg element for a page, which brings the style (CSS). It returns nil when
// there is no such function or it has no flow.
func Flow(ws *model.Workspace, id string) []byte {
	var f *model.Function
	for i := range ws.Functions {
		if ws.Functions[i].ID == id {
			f = &ws.Functions[i]
		}
	}
	if f == nil || len(f.Flow) == 0 {
		return nil
	}
	return []byte(newDrawing(ws, false, nil).flowChart(f))
}

// FlowFile is the flow chart as a file of its own, with its style.
func FlowFile(ws *model.Workspace, id string) []byte {
	if svg := Flow(ws, id); svg != nil {
		return standalone(string(svg))
	}
	return nil
}

// clip shortens a text to at most n characters, with an ellipsis.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n < 2 {
		return "…"
	}
	return strings.TrimRight(string(r[:n-1]), " ,.;-") + "…"
}

func (d *drawing) flowChart(f *model.Function) string {
	// the columns: the elements in the order they first take part, kept together by the top-level component that holds them
	var seen, groups []string
	members := map[string][]string{}
	for _, st := range f.Flow {
		for _, id := range st.At {
			if slices.Contains(seen, id) {
				continue
			}
			seen = append(seen, id)
			g := id
			if o := d.owner(id); o != nil {
				g = o.id
			}
			if !slices.Contains(groups, g) {
				groups = append(groups, g)
			}
			members[g] = append(members[g], id)
		}
	}
	var cols []string
	for _, g := range groups {
		cols = append(cols, members[g]...)
	}
	col := map[string]int{}
	for i, id := range cols {
		col[id] = i
	}
	cx := func(i int) float64 { return fMargin + float64(i)*(fColW+fColGap) + fColW/2 }
	labelled := false
	for _, g := range groups {
		if len(members[g]) > 1 || members[g][0] != g {
			labelled = true
		}
	}
	top := fMargin
	if labelled {
		top += fGroup
	}
	right := fMargin + float64(max(len(cols), 1))*(fColW+fColGap) - fColGap

	var b strings.Builder
	// the names of the groups
	for _, g := range groups {
		ms := members[g]
		if len(ms) == 1 && ms[0] == g {
			continue
		}
		x0, x1 := cx(col[ms[0]])-fColW/2, cx(col[ms[len(ms)-1]])+fColW/2
		name := g
		if n := d.byID[g]; n != nil {
			name = n.name
		}
		fmt.Fprintf(&b, `<g class="grp"><title>%s</title><text x="%.1f" y="%.1f" text-anchor="middle">%s</text><path d="M%.1f %.1fV%.1fH%.1fV%.1f"/></g>`+"\n",
			html.EscapeString(name), (x0+x1)/2, top-8, html.EscapeString(clip(name, int((x1-x0)/6))), x0, top-1, top-4, x1, top-1)
	}

	// the rows of the steps, written first, so that the lifelines know how long they are
	var rows strings.Builder
	y := top + fHead + 14
	at := func(st model.FlowStep) []int {
		var out []int
		for _, id := range st.At {
			if i, ok := col[id]; ok && !slices.Contains(out, i) {
				out = append(out, i)
			}
		}
		slices.Sort(out)
		return out
	}
	for n, st := range f.Flow {
		from := at(st)
		if len(from) == 0 {
			from = []int{0}
		}
		var sub []string
		if len(st.Over) > 0 {
			sub = append(sub, "over "+strings.Join(st.Over, ", "))
		}
		if len(st.Data) > 0 {
			sub = append(sub, "data "+strings.Join(st.Data, ", "))
		}
		title := fmt.Sprintf("Step %d: %s", n+1, st.Step)
		if len(st.At) > 0 {
			title += "\nat " + strings.Join(st.At, ", ")
		}
		if len(sub) > 0 {
			title += "\n" + strings.Join(sub, "\n")
		}
		fmt.Fprintf(&rows, `<g class="st" data-step="%d"><title>%s</title>`, n+1, html.EscapeString(title))
		var to []int
		if len(st.Over) == 1 && n+1 < len(f.Flow) {
			to = at(f.Flow[n+1])
		}
		switch {
		case len(to) > 0:
			// an arrow from the sender nearest the receiver to the receiver
			z := to[0]
			for _, i := range to {
				if !slices.Contains(from, i) {
					z = i
					break
				}
			}
			a := from[0]
			for _, i := range from {
				if abs(cx(i)-cx(z)) < abs(cx(a)-cx(z)) {
					a = i
				}
			}
			ay := y + 28
			if len(from) > 1 { // the other places of the step join the sender
				fmt.Fprintf(&rows, `<path class="ar" d="M%.1f %.1fH%.1f"/>`, cx(from[0]), ay, cx(from[len(from)-1]))
				for _, i := range from {
					fmt.Fprintf(&rows, `<circle class="dot" cx="%.1f" cy="%.1f" r="3"/>`, cx(i), ay)
				}
			}
			x0 := min(cx(a), cx(z))
			if a == z { // the receiver is the sender: a loop on its lifeline
				fmt.Fprintf(&rows, `<path class="ar" d="M%.1f %.1fh34v12h-28"/><path class="ah" d="M%.1f %.1fl8 -4v8z"/>`, cx(a), ay-6, cx(a), ay+6)
				x0 = cx(a)
			} else {
				dir := 1.0
				if cx(z) < cx(a) {
					dir = -1
				}
				fmt.Fprintf(&rows, `<path class="ar" d="M%.1f %.1fH%.1f"/><path class="ah" d="M%.1f %.1fl%.1f -4v8z"/>`, cx(a), ay, cx(z)-dir*7, cx(z), ay, -dir*8)
			}
			span := max(abs(cx(z)-cx(a))-16, 430)
			right = max(right, x0+8+span)
			stepLabel(&rows, x0+8, ay-7, n+1, clip(st.Step, int(span/fChar)-6))
			if len(sub) > 0 {
				fmt.Fprintf(&rows, `<text class="sub" x="%.1f" y="%.1f">%s</text>`, x0+8, ay+15, html.EscapeString(clip(strings.Join(sub, " · "), int(span/5.6))))
			}
			y += fArrow
		case len(st.Over) > 0:
			// sent over several channels, or the last step: no receiver in the flow
			a := from[len(from)-1]
			ay := y + 28
			fmt.Fprintf(&rows, `<path class="ar nx" d="M%.1f %.1fh60"/><path class="ah" d="M%.1f %.1fl-8 -4v8z"/>`, cx(a), ay, cx(a)+66, ay)
			x0 := cx(from[0])
			right = max(right, x0+8+430)
			stepLabel(&rows, x0+8, ay-7, n+1, clip(st.Step, 63))
			fmt.Fprintf(&rows, `<text class="sub" x="%.1f" y="%.1f">%s</text>`, x0+8, ay+15, html.EscapeString(clip(strings.Join(sub, " · "), 76)))
			y += fArrow
		default:
			// the step stays where it is: a note over its places
			x0 := cx(from[0]) - fColW/2 + 6
			x1 := cx(from[len(from)-1]) + fColW/2 - 6
			w := max(x1-x0, 380)
			right = max(right, x0+w)
			fmt.Fprintf(&rows, `<g class="nt"><rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="6"/></g>`, x0, y+4, w, fNote-10)
			stepLabel(&rows, x0+8, y+20, n+1, clip(st.Step, int((w-16)/fChar)-6))
			if len(sub) > 0 {
				fmt.Fprintf(&rows, `<text class="sub" x="%.1f" y="%.1f">%s</text>`, x0+8, y+34, html.EscapeString(clip(strings.Join(sub, " · "), int((w-16)/5.6))))
			}
			y += fNote
		}
		rows.WriteString("</g>\n")
	}
	bottom := y + 6

	// the elements with their lifelines
	for i, id := range cols {
		x := cx(i)
		fmt.Fprintf(&b, `<path class="ll" d="M%.1f %.1fV%.1f"/>`, x, top+fHead, bottom)
		n := d.byID[id]
		name, class, kind, title := id, "pp", "component", id
		if n != nil {
			name, kind, title = n.name, n.kind, elementTitle(n)
			if n.asset {
				class += " a"
			}
		}
		fmt.Fprintf(&b, `<g class="%s" data-kind="%s" data-id="%s"><title>%s</title><rect x="%.1f" y="%.1f" width="%.0f" height="%.0f" rx="8"/><text class="id" x="%.1f" y="%.1f">%s</text><text class="nm" x="%.1f" y="%.1f">%s</text></g>`+"\n",
			class, kind, html.EscapeString(id), html.EscapeString(title), x-fColW/2, top, fColW, fHead,
			x-fColW/2+10, top+17, html.EscapeString(clip(id, 21)), x-fColW/2+10, top+34, html.EscapeString(clip(name, 20)))
	}
	b.WriteString(rows.String())

	width := right + fMargin
	height := bottom + fMargin
	var out strings.Builder
	fmt.Fprintf(&out, `<svg class="af" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" role="img" aria-label="%s">`+"\n",
		width, height, width, height, html.EscapeString(fmt.Sprintf("The flow of %s: %d steps through %d elements, from the top down", f.ID, len(f.Flow), len(cols))))
	out.WriteString(b.String())
	out.WriteString("</svg>")
	return out.String()
}

// stepLabel writes the number of a step in a small pill of the accent, and its text after it, on the base line y.
func stepLabel(b *strings.Builder, x, y float64, n int, text string) {
	w := 9 + 6.2*float64(len(fmt.Sprint(n)))
	fmt.Fprintf(b, `<rect class="nob" x="%.1f" y="%.1f" width="%.1f" height="15" rx="7.5"/><text class="no" x="%.1f" y="%.1f" text-anchor="middle">%d</text><text x="%.1f" y="%.1f">%s</text>`,
		x, y-11, w, x+w/2, y, n, x+w+6, y, html.EscapeString(text))
}

func abs(x float64) float64 {
	if x < 0 {
		return -x
	}
	return x
}
