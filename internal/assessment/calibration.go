package assessment

import (
	"time"

	"github.com/linkdata/khadga/internal/sandbox"
)

// Calibration is a suggested khadga.json limits object for repeating the
// same fixture. A single exercise is no basis for changing global defaults.
type Calibration struct {
	FirstOutput string `json:"first_output"`
	Item        string `json:"item"`
	Turns       int    `json:"turns"`
}

func (m Metrics) calibrate() *Calibration {
	if !m.Gateway || m.Outcome != "COMPLETE" {
		return nil
	}
	var first, item, coverage time.Duration
	var turns int
	for _, p := range m.Phases {
		if len(p.Turns) == 0 {
			continue
		}
		for _, turn := range p.Turns {
			first = max(first, time.Duration(turn.PrefillNS))
		}
		turns = max(turns, len(p.Turns))
		// Only coverage has two attempts sharing an item deadline.
		if p.Activity == sandbox.Analysis {
			coverage += time.Duration(p.DurationNS)
		} else {
			item = max(item, time.Duration(p.DurationNS))
		}
	}
	// Allow for queueing and cold starts. Round up to operational intervals.
	budget := func(peak, unit time.Duration) string {
		return (max(1, (4*peak+unit-1)/unit) * unit).String()
	}
	return &Calibration{FirstOutput: budget(first, 30*time.Second), Item: budget(max(item, coverage), time.Minute), Turns: turns}
}
