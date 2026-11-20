// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Stefanos Flokos

package attack

// FocusFrom is the size from which a picture shows the focus of a tree first: a tree with this many steps and controls
// or more. A smaller tree is read at a glance.
const FocusFrom = 20

// Focus is the part of a large tree that the easiest paths go through. It keeps every step and control on the easiest
// path before the controls or with them, and next to them what the attacker could have taken instead: every other box
// under a box of a path, folded, with the number of steps and controls it hides behind it. So the reader sees the path
// that decides the risk and its alternatives, and the whole tree is one switch away.
//
// It returns nil when the tree is smaller than FocusFrom, has no easiest path, or the focus would leave out less than a
// quarter of it.
func (g *Graph) Focus() *Graph {
	if g.Steps+g.Controls < FocusFrom || (len(g.Base) == 0 && len(g.Residual) == 0) {
		return nil
	}
	// a step, control or threat scenario that comes up again is written in full in one place only
	full := map[string]*Node{}
	var index func(n *Node)
	index = func(n *Node) {
		if n.ID != "" && !n.Seen && !n.Loop {
			if _, ok := full[Key(n.Kind, n.ID)]; !ok {
				full[Key(n.Kind, n.ID)] = n
			}
		}
		for _, k := range n.Kids {
			index(k)
		}
	}
	index(g.Root)
	kids := func(n *Node) []*Node {
		if n.Seen {
			if f := full[Key(n.Kind, n.ID)]; f != nil {
				return f.Kids
			}
		}
		return n.Kids
	}

	// on says whether a node is on a path, or holds something that is
	memo := map[*Node]bool{}
	var on func(n *Node) bool
	on = func(n *Node) bool {
		switch n.Kind {
		case KStep, KControl:
			return g.OnBase(n) || g.OnResidual(n)
		}
		if v, ok := memo[n]; ok {
			return v
		}
		memo[n] = false // a loop holds nothing
		r := false
		for _, k := range kids(n) {
			if on(k) {
				r = true
				break
			}
		}
		memo[n] = r
		return r
	}

	// behind counts the steps and controls under a node
	var behind func(n *Node, seen map[string]bool)
	behind = func(n *Node, seen map[string]bool) {
		for _, k := range kids(n) {
			if k.ID != "" {
				key := Key(k.Kind, k.ID)
				if seen[key] || k.Loop {
					continue
				}
				seen[key] = true
			}
			behind(k, seen)
		}
	}

	f := &Graph{Base: g.Base, Residual: g.Residual, Focused: true}
	written := map[string]bool{}
	drawn := map[string]bool{}
	// a folded box, with the steps, controls and threat scenarios under it, counted once the whole focus is drawn
	type fold struct {
		c, n  *Node
		under map[string]bool
	}
	var folds []fold
	var keep func(n *Node, open bool) *Node
	keep = func(n *Node, open bool) *Node {
		c := &Node{Kind: n.Kind, ID: n.ID, Name: n.Name, How: n.How, Excluded: n.Excluded, Level: n.Level, Points: n.Points, Loop: n.Loop}
		key := Key(n.Kind, n.ID)
		if n.ID != "" && (n.Kind == KStep || n.Kind == KControl) {
			drawn[key] = true
		}
		switch {
		case n.Loop:
			return c
		case n.ID != "" && written[key]:
			c.Seen = true
			return c
		case !open:
			under := map[string]bool{}
			behind(n, under)
			folds = append(folds, fold{c, n, under})
			return c
		}
		if n.ID != "" {
			written[key] = true
		}
		for _, k := range kids(n) {
			// what is on a path is opened. Next to it, an operator shows its boxes, and a box is folded.
			c.Kids = append(c.Kids, keep(k, on(k) || k.Kind == KAny || k.Kind == KAll))
		}
		return c
	}
	f.Root = keep(g.Root, true)
	// A folded box counts only the steps and controls that the focus does not show elsewhere, so that its number is what
	// opening it would add. A box that would add nothing hides only how its parts hang together, so it is drawn open.
	// Opening it adds boxes that are drawn already, so drawn stays the same, and what it folds in turn is opened too.
	for i := 0; i < len(folds); i++ {
		fo := folds[i]
		for k := range fo.under {
			if !drawn[k] && k[:len(KThreat)] != string(KThreat) {
				fo.c.Folded++
			}
		}
		if fo.c.Folded > 0 || len(kids(fo.n)) == 0 {
			continue
		}
		if key := Key(fo.n.Kind, fo.n.ID); fo.n.ID != "" && written[key] {
			fo.c.Seen = true
			continue
		} else if fo.n.ID != "" {
			written[key] = true
		}
		for _, k := range kids(fo.n) {
			fo.c.Kids = append(fo.c.Kids, keep(k, on(k) || k.Kind == KAny || k.Kind == KAll))
		}
	}
	for key := range drawn {
		if key[:len(KStep)+1] == string(KStep)+":" {
			f.Steps++
		} else {
			f.Controls++
		}
	}
	all := g.Steps + g.Controls
	if 4*(f.Steps+f.Controls) > 3*all {
		return nil
	}
	f.Hidden = all - f.Steps - f.Controls
	return f
}
