package synthetic

import "testing"

func TestClassify(t *testing.T) {
	pass := checkResult{Status: accepted}
	na := checkResult{Status: notApplicable, Reason: "no memory image"}
	failure := checkResult{Status: blocked, Reason: "plugin failed"}
	plugin := gap{
		ID: "plugin", Work: "enumerate jobs", Cause: failure.Reason,
		Alternatives: "checked logs", Conclusions: "job history",
		Confidence: "reduced", Uncertainty: "earlier jobs", Resolution: "retry plugin",
	}
	memory := plugin
	memory.ID, memory.Cause = "memory", "missing symbols"
	coverage := plugin
	coverage.ID = "coverage"
	checks := func(present bool, row, tool, mem checkResult) assessment {
		return assessment{MemoryPresent: present, Results: map[string]checkResult{
			"coverage": row, "plugin": tool, "memory": mem,
		}}
	}
	unknown := checks(true, pass, pass, pass)
	delete(unknown.Results, "coverage")
	unknown.Results["replacement"] = pass
	extra := checks(true, pass, pass, pass)
	extra.Results["extra"] = pass
	missing := checks(true, pass, pass, pass)
	delete(missing.Results, "plugin")
	withGap := checks(false, pass, failure, na)
	for _, tc := range []struct {
		name string
		a    assessment
		gaps []gap
		want string
	}{
		{"all passed", checks(true, pass, pass, pass), nil, released},
		{"genuine N/A", checks(false, pass, pass, na), nil, released},
		{"plugin failure", withGap, []gap{plugin}, completeWithLimitations},
		{"both failures", checks(true, pass, failure, checkResult{blocked, memory.Cause}), []gap{memory, plugin}, completeWithLimitations},
		{"mandatory failure disclosed", checks(false, failure, failure, na), []gap{coverage, plugin}, incomplete},
		{"mandatory waived", checks(false, checkResult{Status: "WAIVED"}, pass, na), nil, incomplete},
		{"mandatory N/A", checks(false, na, pass, na), nil, incomplete},
		{"applicable memory N/A", checks(true, pass, pass, na), nil, incomplete},
		{"unjustified N/A", checks(false, pass, pass, checkResult{notApplicable, " "}), nil, incomplete},
		{"absent memory claimed passed", checks(false, pass, pass, pass), nil, incomplete},
		{"missing result", missing, nil, incomplete},
		{"extra result", extra, nil, incomplete},
		{"substituted result", unknown, nil, incomplete},
		{"omitted gap", withGap, nil, incomplete},
		{"duplicate gap", withGap, []gap{plugin, plugin}, incomplete},
		{"wrong gap", withGap, []gap{memory}, incomplete},
		{"invented gap", checks(true, pass, pass, pass), []gap{plugin}, incomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := classify(tc.a, tc.gaps)
			if got != tc.want || (err != nil) != (tc.want == incomplete) {
				t.Fatalf("got %q, %v, want %q", got, err, tc.want)
			}
		})
	}

	for field, invalidate := range map[string]func(*gap){
		"work":         func(g *gap) { g.Work = " " },
		"cause":        func(g *gap) { g.Cause = "different failure" },
		"alternatives": func(g *gap) { g.Alternatives = "" },
		"conclusions":  func(g *gap) { g.Conclusions = "" },
		"confidence":   func(g *gap) { g.Confidence = "" },
		"uncertainty":  func(g *gap) { g.Uncertainty = "" },
		"resolution":   func(g *gap) { g.Resolution = "" },
	} {
		t.Run("invalid "+field, func(t *testing.T) {
			g := plugin
			invalidate(&g)
			if got, err := classify(withGap, []gap{g}); got != incomplete || err == nil {
				t.Fatalf("accepted partial disclosure: %q, %v", got, err)
			}
		})
	}
}
