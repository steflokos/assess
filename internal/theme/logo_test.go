// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Stefanos Flokos

package theme

import (
	"encoding/xml"
	"os"
	"strings"
	"testing"
)

// The logo that the pictures draw is the logo of the repository.
func TestTheLogoIsTheLogoOfTheRepository(t *testing.T) {
	data, err := os.ReadFile("../../assets/assess-logo.svg")
	if err != nil {
		t.Fatal(err)
	}
	asset := string(data)
	for _, d := range logoPaths {
		if !strings.Contains(asset, `d="`+d+`"`) {
			t.Errorf("a shape of the logo differs from assets/assess-logo.svg: %.40s", d)
		}
	}
	if strings.Count(asset, "<path") != len(logoPaths) || !strings.Contains(asset, `stop-color="`+LogoFrom+`"`) || !strings.Contains(asset, `stop-color="`+LogoTo+`"`) {
		t.Error("the logo has other shapes or colours than assets/assess-logo.svg")
	}
	for _, svg := range []string{Logo(16, "l"), "<svg>" + LogoMark(1, 2, 14, "m") + "</svg>"} {
		if err := xml.Unmarshal([]byte(svg), new(struct{})); err != nil {
			t.Errorf("not well formed: %v", err)
		}
	}
	if Light("accent") != "#2A5298" || Light("nope") != "" {
		t.Error("Light reads the light value of a token")
	}
}
