// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Stefanos Flokos

package diagram_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/steflokos/assess/internal/diagram"
	"github.com/steflokos/assess/internal/engine"
)

func TestLayersAreTheFlowsAndTheChannels(t *testing.T) {
	ws := open(t, nil)
	got := ""
	for _, l := range diagram.Layers(ws, nil) {
		got += fmt.Sprintf("%s %s %q parts=%v data=%v steps=%d\n", l.Key, l.Kind, l.Label(), l.Parts, l.Data, l.Steps)
	}
	want := `fn:update function "Update the gateway" parts=[gateway api-interface] data=[update-package firmware-image device-key] steps=3
ch:service-link channel "Service link" parts=[gateway api-interface] data=[update-package] steps=2
`
	if got != want {
		t.Errorf("the layers:\n%s\nwant:\n%s", got, want)
	}
}

func TestMapOfTheTestProject(t *testing.T) {
	ws := open(t, nil)
	svg := diagram.Map(ws, nil)
	if svg == nil {
		t.Fatal("no map")
	}
	wellFormed(t, svg)
	text := string(svg)
	for _, want := range []string{
		`<svg class="am"`, `role="img"`, `ITEM BOUNDARY<tspan class="bnn" dx="8">Test gateway</tspan>`,
		`data-kind="component" data-id="gateway"`, `data-kind="interface" data-id="api-interface"`, `data-kind="data" data-id="update-package"`,
		">Gateway</text>", ">Backend</text>", "external interface", "entry point",
		// a hidden layer for the flow and one for the channel, which a page shows
		`<g class="rt" data-k="fn:update" data-kind="function" data-label="Update the gateway" data-steps="3" data-on="gateway api-interface" data-data="update-package firmware-image device-key">`,
		`<g class="rt" data-k="ch:service-link" data-kind="channel"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the map lacks %s", want)
		}
	}
	// the parts are numbered in the order they first take part, and every transfer is an arrow
	fn := regexp.MustCompile(`(?s)<g class="rt" data-k="fn:update".*?</g>\n</g>`).FindString(text)
	if strings.Count(fn, `class="bdg"`) != 2 || strings.Count(fn, `class="ar"`) != 2 || !strings.Contains(fn, "Step 1 over service-link: The gateway asks the backend for a package") {
		t.Errorf("the layer of the flow:\n%s", fn)
	}
	if strings.Contains(text, "<style>") || strings.Contains(text, "<script") || strings.Contains(text, `href="http`) {
		t.Error("the map for a page has no style of its own, no script and loads nothing")
	}
	if again := diagram.Map(ws, nil); string(again) != text {
		t.Error("the same files draw the same bytes")
	}
	file := string(diagram.MapFile(ws, nil))
	wellFormed(t, []byte(file))
	if !strings.Contains(file, "<style>") || !strings.Contains(file, `<rect class="bg"`) || !strings.Contains(file, `<g class="sig">`) {
		t.Error("a file of its own has its style and a white background")
	}
}

func TestFlowChartOfAFunction(t *testing.T) {
	ws := open(t, nil)
	svg := diagram.Flow(ws, "update")
	if svg == nil {
		t.Fatal("no chart")
	}
	wellFormed(t, svg)
	text := string(svg)
	for _, want := range []string{
		`<svg class="af"`, `aria-label="The flow of update: 3 steps through 2 elements, from the top down"`,
		`data-kind="component" data-id="gateway"`, `data-kind="interface" data-id="api-interface"`,
		// one row for each step: two arrows over the channel, and a note for the step that stays where it is
		`data-step="1"`, `data-step="2"`, `data-step="3"`, "over service-link · data update-package", `class="nt"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the chart lacks %s", want)
		}
	}
	if strings.Count(text, `class="ah"`) != 2 {
		t.Errorf("two steps send, so two arrow heads: %d", strings.Count(text, `class="ah"`))
	}
	if diagram.Flow(ws, "nope") != nil {
		t.Error("no chart for a function that does not exist")
	}
	if file := diagram.FlowFile(ws, "update"); !strings.Contains(string(file), "<style>") {
		t.Error("a file of its own has its style")
	}
}

func TestTheMapAndTheChartWriteNamesAsText(t *testing.T) {
	evil := `<script>alert("x")</script> & "q"`
	quoted := "'" + strings.ReplaceAll(evil, "'", "''") + "'"
	ws := open(t, map[string]string{
		"item/architecture.yaml": "component backend:\n  name: " + quoted + "\n\n  interface api-interface:\n    name: A\n\ncomponent gateway:\n  name: G\n",
		"item/channels.yaml":     "channel service-link:\n  name: " + quoted + "\n  between: [gateway, api-interface]\n",
		"item/functions.yaml":    "function update:\n  name: " + quoted + "\n  flow:\n    - step: " + quoted + "\n      at: gateway\n      over: service-link\n    - step: x\n      at: api-interface\n",
	})
	for name, svg := range map[string][]byte{"map": diagram.Map(ws, nil), "chart": diagram.Flow(ws, "update")} {
		wellFormed(t, svg)
		if strings.Contains(string(svg), "<script>") || !strings.Contains(string(svg), "&lt;script&gt;") {
			t.Errorf("the %s shows a name as text", name)
		}
	}
}

// With the calculation the map shows the analysis: the highest risk on each asset, and the easiest path of each threat
// scenario in the order of the attacker.
func TestTheMapShowsTheAnalysis(t *testing.T) {
	ws := open(t, nil)
	rep, err := engine.Run(ws, engine.Options{})
	if err != nil {
		t.Fatal(err)
	}
	an := diagram.Analyse(ws, rep)
	if r := an.Risk["update-package"]; r.Residual != 2 || r.Base != 5 || r.Threat != "update-package-tampering" {
		t.Errorf("the risk on update-package: %+v", r)
	}
	// the key of the gateway is read first, and then the gateway is impersonated at the API
	var got []string
	for _, a := range an.Attacks {
		if a.Threat == "api-interface-spoofing" {
			if a.Goal != "api-interface" {
				t.Errorf("the goal is %q", a.Goal)
			}
			for _, s := range a.Steps {
				got = append(got, s.Target)
			}
		}
	}
	if strings.Join(got, " ") != "device-key api-interface" {
		t.Errorf("the targets of the path in the order of the attacker: %v", got)
	}

	svg := diagram.Map(ws, an)
	wellFormed(t, svg)
	text := string(svg)
	for _, want := range []string{
		`<g class="rk v2"><title>Highest risk on update-package: 2 with the controls, 5 before them (update-package-tampering)`,
		`<g class="rt" data-k="ts:api-interface-spoofing" data-kind="threat" data-label="Spoofing of API interface" data-steps="2" data-on="device-key api-interface" data-data="" data-goal="api-interface">`,
		`class="bdg atk"`, `class="ar atk"`, "highest risk on the part, with the controls",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the map lacks %s", want)
		}
	}
	layers := 0
	for _, l := range diagram.Layers(ws, an) {
		if l.Kind == "threat" {
			layers++
		}
	}
	if layers != len(an.Attacks) || layers == 0 {
		t.Errorf("%d layers of threat scenarios for %d paths", layers, len(an.Attacks))
	}
	// without the calculation the map shows the architecture alone
	if plain := string(diagram.Map(ws, nil)); strings.Contains(plain, `class="rk`) || strings.Contains(plain, `data-k="ts:`) {
		t.Error("no risk and no paths without the calculation")
	}
	if diagram.Analyse(ws, nil) != nil {
		t.Error("no analysis without a calculation")
	}
}
