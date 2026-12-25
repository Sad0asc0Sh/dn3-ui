package match

import "testing"

func TestDetectOverlapsReadOnlyDiagnostics(t *testing.T) {
	groups := []Group{
		{ID: 1, Domains: []string{"domain:anthropic.com"}, Geosite: []string{"anthropic"}},
		{ID: 3, Domains: []string{"api.anthropic.com", "youtube.com"}, Geosite: []string{"anthropic", "youtube"}},
	}
	// Priority order remains strictly untouched: group 1 wins over group 3.
	m := Build(groups, nil)
	if got := m.Match("api.anthropic.com"); got != 1 {
		t.Fatalf("priority changed: got group %d want 1", got)
	}
	ovs := DetectOverlaps(groups, nil)
	if len(ovs) < 2 {
		t.Fatalf("expected at least 2 overlaps (geosite:anthropic and api.anthropic.com), got %+v", ovs)
	}
	foundGeo, foundDom := false, false
	for _, ov := range ovs {
		if ov.Kind == "geosite" && ov.Rule == "geosite:anthropic" && ov.HigherGroup == 1 && ov.LowerGroup == 3 {
			foundGeo = true
		}
		if ov.Kind == "domain" && ov.Rule == "api.anthropic.com" && ov.HigherGroup == 1 && ov.LowerGroup == 3 {
			foundDom = true
		}
	}
	if !foundGeo || !foundDom {
		t.Fatalf("missing expected overlaps: %+v", ovs)
	}
}
