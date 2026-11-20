// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Stefanos Flokos

package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/steflokos/assess/internal/atomic"
	"github.com/steflokos/assess/internal/attack"
	"github.com/steflokos/assess/internal/diagram"
	"github.com/steflokos/assess/internal/engine"
	"github.com/steflokos/assess/internal/model"
)

// defaultDiagram is where the picture of the architecture goes unless -o says otherwise.
const defaultDiagram = "out/architecture.svg"

// runDiagram draws the architecture of a project as one SVG image. -map draws it without the channels, -threat the
// attack tree of one threat scenario and -function the flow chart of one function:
//
//	assess diagram [-map | -threat id | -function id] [-o file] [dir]
func runDiagram(args []string, stdout, stderr io.Writer) int {
	fl := newFlagSet("diagram", stderr)
	outFile := fl.String("o", "", "file to write, or - for standard output (default "+defaultDiagram+" in the project, out/map.svg with -map, out/attack-<id>.svg with -threat or out/flow-<id>.svg with -function)")
	threat := fl.String("threat", "", "draw the attack tree of this threat scenario instead of the architecture")
	function := fl.String("function", "", "draw the flow of this function as a chart, one row for each step, instead of the architecture")
	plain := fl.Bool("map", false, "draw the architecture without the channels: the components with their interfaces and data, with the highest risk on each asset")
	focus := fl.Bool("focus", false, "with -threat: draw only the part of a large tree that the easiest paths go through, with what they could take instead folded")
	if err := fl.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if n := countTrue(*threat != "", *function != "", *plain); n > 1 {
		fmt.Fprintln(stderr, "assess diagram: choose one of -map, -threat and -function")
		return exitUsage
	}
	if *focus && *threat == "" {
		fmt.Fprintln(stderr, "assess diagram: -focus goes with -threat")
		return exitUsage
	}
	dir, ok := oneDir(fl, "diagram", stderr)
	if !ok {
		return exitUsage
	}
	res, ok := loadChecked(textOutput("diagram", stdout, stderr), dir)
	if !ok {
		return exitFindings
	}
	var svg []byte
	def := defaultDiagram
	switch {
	case *threat != "":
		var err error
		if svg, err = attackSVG(res.Workspace, *threat, *focus); err != nil {
			fmt.Fprintln(stderr, "assess diagram:", err)
			return exitUsage
		}
		def = "out/attack-" + *threat + ".svg"
	case *function != "":
		if svg = diagram.FlowFile(res.Workspace, *function); svg == nil {
			fmt.Fprintf(stderr, "assess diagram: no function with id %s that has a flow\n", *function)
			return exitUsage
		}
		def = "out/flow-" + *function + ".svg"
	case *plain:
		def = "out/map.svg"
		// the risk on the parts comes from the calculation. Without one, the map shows the architecture alone.
		var an *diagram.Analysis
		if rep, err := engine.Run(res.Workspace, engine.Options{}); err == nil {
			an = diagram.Analyse(res.Workspace, rep)
		}
		svg = diagram.MapFile(res.Workspace, an)
	default:
		svg = diagram.SVG(res.Workspace)
	}
	if svg == nil {
		fmt.Fprintln(stdout, "nothing to draw: no component is written in item/ yet")
		return exitOK
	}
	if *outFile == "-" {
		stdout.Write(svg)
		return exitOK
	}
	path := *outFile
	if path == "" {
		path = filepath.Join(dir, filepath.FromSlash(def))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		fmt.Fprintln(stderr, "assess diagram:", err)
		return exitUsage
	}
	if err := atomic.WriteFile(path, svg, 0o644); err != nil {
		fmt.Fprintln(stderr, "assess diagram:", err)
		return exitUsage
	}
	fmt.Fprintf(stderr, "assess: wrote %s\n", path)
	return exitOK
}

// attackSVG draws the attack tree of a threat scenario, with its easiest paths marked. With focus a large tree is drawn
// as the part that the easiest paths go through; a small one is drawn whole.
func attackSVG(ws *model.Workspace, threat string, focus bool) ([]byte, error) {
	rep, err := engine.Run(ws, engine.Options{})
	if err != nil {
		return nil, err
	}
	var base, resid *engine.Path
	for _, r := range rep.Threats {
		if r.Threat == threat {
			if r.Base != nil {
				base = &r.Base.Best
			}
			if r.Residual != nil {
				resid = &r.Residual.Best
			}
		}
	}
	g := attack.NewIndex(ws).Graph(threat, base, resid)
	if g == nil {
		return nil, fmt.Errorf("no threat scenario with id %s", threat)
	}
	if !g.Drawable() {
		return nil, fmt.Errorf("the attack tree of %s has %d steps and controls, which is too many to draw", threat, g.Steps+g.Controls)
	}
	label := "The structure of the attack on " + threat + ", read from left to right up to the goal"
	if f := g.Focus(); focus && f != nil {
		return []byte(attack.Layout(f).Standalone(label + ", the part the easiest paths go through")), nil
	}
	return []byte(attack.Layout(g).Standalone(label)), nil
}

// countTrue counts the conditions that hold.
func countTrue(conds ...bool) int {
	n := 0
	for _, c := range conds {
		if c {
			n++
		}
	}
	return n
}
