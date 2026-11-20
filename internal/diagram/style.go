// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Stefanos Flokos

package diagram

import (
	"fmt"
	"strings"

	"github.com/steflokos/assess/internal/theme"
)

// The map and the flow charts look like the rest of assess: the parts are cards with the colours of the theme, quiet on
// purpose. An external interface has a tint of the warning colour and data that is an asset a tint of the info colour, the two
// ends of the logo. The accent, the brand blue, is kept for what the reader picked: the parts of a flow or a channel, its arrows
// and its numbers.

// tokens is which colour of the theme each custom property takes, with the fallback of a file that stands alone. A tint is
// mixed from a colour of the theme and the surface.
var tokens = []struct{ name, value, light string }{
	{"ink", "var(--fg)", theme.Light("fg")},
	{"muted", "var(--muted)", theme.Light("muted")},
	{"faint", "var(--faint)", theme.Light("faint")},
	{"box", "var(--surface)", theme.Light("surface")},
	{"box2", "var(--raised)", theme.Light("raised")},
	{"frame", "var(--bg)", theme.Light("bg")},
	{"canvas", "var(--surface)", theme.Light("surface")},
	{"line", "var(--line-2)", theme.Light("line-2")},
	{"soft", "var(--line)", theme.Light("line")},
	{"edge", "var(--muted)", theme.Light("muted")},
	{"ext", "color-mix(in srgb, var(--warning) 22%, var(--surface))", "#F1E2C9"},
	{"int", "var(--sunken)", theme.Light("sunken")},
	{"data", "color-mix(in srgb, var(--info) 14%, var(--surface))", "#DDEDF2"},
	{"entry", "var(--danger)", theme.Light("danger")},
	{"hl", "var(--accent)", theme.Light("accent")},
	{"hl-bg", "var(--accent-soft)", theme.Light("accent-soft")},
	{"hl-ink", "var(--surface)", theme.Light("surface")},
	{"flow", "var(--muted)", theme.Light("muted")},
	{"atk", "var(--danger)", theme.Light("danger")},
	{"atk-bg", "color-mix(in srgb, var(--danger) 12%, var(--surface))", "#F9E1E3"},
	{"r1", "var(--ok-bg)", theme.Light("ok-bg")}, {"r1t", "var(--ok-fg)", theme.Light("ok-fg")},
	{"r2", "var(--yl-bg)", theme.Light("yl-bg")}, {"r2t", "var(--yl-fg)", theme.Light("yl-fg")},
	{"r3", "var(--or-bg)", theme.Light("or-bg")}, {"r3t", "var(--or-fg)", theme.Light("or-fg")},
	{"r4", "var(--rd-bg)", theme.Light("rd-bg")}, {"r4t", "var(--rd-fg)", theme.Light("rd-fg")},
	{"r5", "var(--dk-bg)", theme.Light("dk-bg")}, {"r5t", "var(--dk-fg)", theme.Light("dk-fg")},
}

func colours(css string) string {
	for _, p := range tokens {
		css = strings.ReplaceAll(css, "{"+p.name+"}", "var(--am-"+p.name+","+p.light+")")
	}
	return css
}

// CSS is the style of the map (class am) and of the flow chart of a function (class af).
//
// A page shows a layer of the map by giving it the class show, the svg the class focus, every element that takes part
// the class on and the data it handles the class dat. Everything else is dimmed then.
var CSS = colours(`.am,.af{display:block;font-family:var(--sans,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif)}
.am text,.af text{fill:{ink}}
.am .cap,.af .grp text{font-size:9.5px;font-weight:700;letter-spacing:.08em;fill:{muted}}
.am .bnd{fill:{frame};stroke:{edge};stroke-width:1.2;stroke-dasharray:8 5}
.am .bnn{font-size:11.5px;font-weight:600;letter-spacing:0;fill:{ink}}
.am .el>rect{fill:{box};stroke:{line};stroke-width:1}
.am .cp.n>rect{fill:{box2}}
.am .cp.a>rect{stroke:{edge};stroke-width:1.5}
.am .nm{font-size:12px;font-weight:600}
.am .cp:not(.a) .nm,.am .if:not(.a) text,.am .dt:not(.a) text{fill:{faint}}
.am .if text,.am .dt text,.am .key text{font-size:10px}
.am .key text{fill:{muted}}
.am .if.ext>rect{fill:{ext}}
.am .if.int>rect{fill:{int}}
.am .dt.a>rect{fill:{data}}
.am .if.a>rect,.am .dt.a>rect{stroke:{edge};stroke-width:1.3}
.am .epd{fill:{entry};stroke:{box};stroke-width:1.5}
.am .el{transition:opacity .15s}
.am .el[data-id]{cursor:pointer}
.am .el[data-id]:hover>rect{stroke-width:2.2}
.am .rt{display:none}
.am .rt.show{display:inline}
.am.focus .el{opacity:.25}
.am.focus .el.on,.am.focus .el.dat{opacity:1}
.am .el.on>rect{stroke:{hl};stroke-width:2.2}
.am .cp.on>rect{fill:{hl-bg}}
.am .el.dat:not(.on)>rect{stroke:{hl};stroke-dasharray:3 2}
.am .ar,.af .ar{fill:none;stroke:{hl};stroke-width:1.8;stroke-linecap:round}
.am .ar{pointer-events:stroke}
.am .ar.nx,.af .ar.nx{stroke-dasharray:5 4;stroke-width:1.4}
.am .ah,.am .hub,.af .ah{fill:{hl}}
.am .bdg circle{fill:{hl};stroke:{box};stroke-width:2}
.am .bdg text{font-size:10px;font-weight:700;fill:{hl-ink}}
.am .ar.atk{stroke:{atk}}.am .ah.atk{fill:{atk}}.am .bdg.atk circle{fill:{atk}}
.am.atk .el.on>rect{stroke:{atk}}.am.atk .cp.on>rect{fill:{atk-bg}}
.am.focus .el.goal{opacity:1}.am .el.goal>rect{stroke:{atk};stroke-width:2.8}.am .cp.goal>rect{fill:{atk-bg}}
.am .rk text{font-size:9px;font-weight:700;text-anchor:middle}
.am .rk.v0 rect,.am .rk.v1 rect{fill:{r1}}.am .rk.v0 text,.am .rk.v1 text{fill:{r1t}}
.am .rk.v2 rect{fill:{r2}}.am .rk.v2 text{fill:{r2t}}
.am .rk.v3 rect{fill:{r3}}.am .rk.v3 text{fill:{r3t}}
.am .rk.v4 rect{fill:{r4}}.am .rk.v4 text{fill:{r4t}}
.am .rk.v5 rect{fill:{r5}}.am .rk.v5 text{fill:{r5t}}
.af .grp path{fill:none;stroke:{line}}
.af .pp>rect{fill:{box};stroke:{line};stroke-width:1.1}
.af .pp.a>rect{stroke:{edge};stroke-width:1.4}
.af .pp .id{font-size:10px;font-family:var(--mono,ui-monospace,Menlo,Consolas,monospace);fill:{muted}}
.af .pp .nm{font-size:11.5px;font-weight:600}
.af .pp[data-id]{cursor:pointer}
.af .pp[data-id]:hover>rect{stroke-width:2.2}
.af .ll{stroke:{line};stroke-dasharray:3 4}
.af .ar{stroke:{flow};stroke-width:1.4}
.af .ah,.af .dot{fill:{flow}}
.af .st text{font-size:11.5px;paint-order:stroke;stroke:{canvas};stroke-width:4px;stroke-linejoin:round}
.af .st .nob{fill:{hl-bg}}
.af .st text.no{font-size:10px;font-weight:700;fill:{hl};stroke:none}
.af .st .sub{font-size:10px;fill:{muted}}
.af .nt>rect{fill:{box2};stroke:{soft}}
.af .st:hover .ar{stroke:{hl}}
.af .st:hover .ah,.af .st:hover .dot{fill:{hl}}
.af .st:hover .nt>rect{stroke:{hl}}
.am .sig text,.af .sig text{font-size:11px;font-weight:650;fill:{muted}}`)

// Theme sets the colours of the map and the flow charts from the palette of a page that has a light and a dark theme.
var Theme = func() string {
	var b strings.Builder
	b.WriteString(":root{")
	for _, p := range tokens {
		fmt.Fprintf(&b, "--am-%s:%s;", p.name, p.value)
	}
	b.WriteString("}")
	return b.String()
}()

const signHeight = 30.0

// standalone turns a picture for a page into a file of its own: with its style, a white background and the logo of assess in the
// bottom right corner. The background has the class bg, so that a page that puts the file in can take it out again.
func standalone(svg string) []byte {
	var w, h float64
	if i := strings.Index(svg, `viewBox="0 0 `); i >= 0 {
		fmt.Sscanf(svg[i+len(`viewBox="0 0 `):], "%g %g", &w, &h)
	}
	head := fmt.Sprintf(`viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f"`, w, h, w, h)
	svg = strings.Replace(svg, head, fmt.Sprintf(`viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f"`, w, h+signHeight, w, h+signHeight), 1)
	i := strings.Index(svg, ">") + 1
	sig := fmt.Sprintf(`<g class="sig">%s<text x="%.1f" y="%.1f" text-anchor="end">assess</text></g>`, theme.LogoMark(w-16-58, h+signHeight-24, 16, "assess-logo"), w-16, h+signHeight-12)
	end := strings.LastIndex(svg, "</svg>")
	return []byte(svg[:i] + "\n<style>" + CSS + "</style>\n" + `<rect class="bg" width="100%" height="100%" fill="#ffffff"/>` + svg[i:end] + sig + "</svg>\n")
}
