package assessment

import (
	"testing"
	"time"

	"github.com/linkdata/khadga/internal/responses"
	"github.com/linkdata/khadga/internal/sandbox"
)

func TestCalibrate(t *testing.T) {
	turns := []responses.Stats{{PrefillNS: int64(15*time.Second + 1)}, {PrefillNS: int64(time.Second)}}
	m := Metrics{Outcome: "COMPLETE", Phases: []Phase{
		{Activity: sandbox.Validate, DurationNS: int64(time.Hour)},
		{Activity: sandbox.Analysis, DurationNS: int64(20 * time.Second), Turns: turns},
		{Activity: sandbox.Analysis, DurationNS: int64(26 * time.Second), Turns: turns},
		{Activity: sandbox.Review, DurationNS: int64(30 * time.Second), Turns: turns},
	}}
	if m.calibrate() != nil {
		t.Fatal("generated a recommendation from a stub")
	}
	m.Gateway = true
	if got := m.calibrate(); got == nil || *got != (Calibration{"1m30s", "4m0s", 2}) {
		t.Fatalf("unexpected calibration: %+v", got)
	}
	m.Phases[3].DurationNS = int64(75 * time.Second)
	if got := m.calibrate(); got == nil || got.Item != "5m0s" {
		t.Fatalf("missed slowest item: %+v", got)
	}
	m.Outcome = "INCOMPLETE"
	if m.calibrate() != nil {
		t.Fatal("generated a recommendation from an incomplete exercise")
	}
}
