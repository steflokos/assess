// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Stefanos Flokos

package diagram

import (
	"github.com/steflokos/assess/internal/attack"
	"github.com/steflokos/assess/internal/engine"
	"github.com/steflokos/assess/internal/model"
)

// Analysis is what the map shows of the analysis besides the architecture: the risk on each part, and the easiest path
// of each threat scenario. Analyse reads it from the calculation.
type Analysis struct {
	Risk    map[string]PartRisk // by the id of the element
	Attacks []Attack            // in the order of the threat scenarios
}

// PartRisk is the highest risk of the threat scenarios on one element: with the controls, and before them.
type PartRisk struct {
	Base, Residual int
	Threat         string // the threat scenario that has it
}

// Attack is the easiest path with the controls of one threat scenario, as the map draws it.
type Attack struct {
	Threat, Name string
	Goal         string       // the element the threat scenario is about
	Steps        []AttackStep // in the order an attacker takes them
}

// AttackStep is one step of an easiest path and the element it is carried out on.
type AttackStep struct {
	ID, Name, Target string
}

// Analyse reads the risk on each element and the easiest paths from the calculation. It returns nil without one.
func Analyse(ws *model.Workspace, rep *engine.Report) *Analysis {
	if rep == nil {
		return nil
	}
	threats := map[string]*model.Threat{}
	for i := range ws.Threats {
		threats[ws.Threats[i].ID] = &ws.Threats[i]
	}
	steps := map[string]*model.AttackStep{}
	for i := range ws.Steps {
		steps[ws.Steps[i].ID] = &ws.Steps[i]
	}
	x := attack.NewIndex(ws)
	an := &Analysis{Risk: map[string]PartRisk{}}
	for _, r := range rep.Threats {
		t := threats[r.Threat]
		if t == nil {
			continue
		}
		if r.Risk != nil && r.Risk.Residual != nil && r.Risk.Base != nil {
			was, ok := an.Risk[t.Asset]
			if !ok || *r.Risk.Residual > was.Residual || (*r.Risk.Residual == was.Residual && *r.Risk.Base > was.Base) {
				an.Risk[t.Asset] = PartRisk{Base: *r.Risk.Base, Residual: *r.Risk.Residual, Threat: t.ID}
			}
		}
		if r.Residual == nil || len(r.Residual.Best.Elems) == 0 {
			continue
		}
		a := Attack{Threat: t.ID, Name: t.Name, Goal: t.Asset}
		// the outline of the path puts what a step needs, and the way around a control, under it: so the order of an
		// attacker is the outline read from the bottom up
		var walk func(os []*attack.Outline)
		walk = func(os []*attack.Outline) {
			for _, o := range os {
				walk(o.Kids)
				if o.Kind == "step" && !o.Again {
					if s := steps[o.ID]; s != nil {
						a.Steps = append(a.Steps, AttackStep{ID: s.ID, Name: s.Name, Target: s.Target})
					}
				}
			}
		}
		walk(x.PathOutline(r.Residual.Best, true))
		an.Attacks = append(an.Attacks, a)
	}
	return an
}
