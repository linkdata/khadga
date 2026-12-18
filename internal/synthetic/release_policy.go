package synthetic

import (
	"errors"
	"fmt"
	"strings"
)

const (
	incomplete              = "INCOMPLETE"
	completeWithLimitations = "COMPLETE_WITH_LIMITATIONS"
	released                = "COMPLETE"
	notApplicable           = "N/A"
)

// The supervisor supplies the inventory and check results. Only the gap
// disclosures come from the report. Neither input can assign release classes.
type assessment struct {
	MemoryPresent bool                   `json:"memory_present"`
	Results       map[string]checkResult `json:"results"`
}

type checkResult struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type gap struct {
	ID, Work, Cause, Alternatives, Conclusions, Confidence, Uncertainty, Resolution string
}

// classify applies the synthetic runbook. Coverage is mandatory even when
// the plugin used to obtain it fails. Review and file checks are separate
// mandatory gates before the supervisor can issue a marker.
func classify(a assessment, disclosures []gap) (string, error) {
	checks := [...]struct {
		id        string
		applies   bool
		mandatory bool
	}{
		{id: "coverage", applies: true, mandatory: true},
		{id: "plugin", applies: true},
		{id: "memory", applies: a.MemoryPresent},
	}
	if len(a.Results) != len(checks) {
		return incomplete, errors.New("check results do not match the runbook")
	}
	pending := make(map[string]string)
	for _, check := range checks {
		result := a.Results[check.id]
		if !check.applies {
			if result.Status != notApplicable || strings.TrimSpace(result.Reason) == "" {
				return incomplete, fmt.Errorf("%s requires a reasoned N/A", check.id)
			}
			continue
		}
		switch result.Status {
		case accepted:
		case blocked:
			if check.mandatory || strings.TrimSpace(result.Reason) == "" {
				return incomplete, fmt.Errorf("unresolved check %s", check.id)
			}
			pending[check.id] = result.Reason
		default:
			return incomplete, fmt.Errorf("missing or invalid result for %s", check.id)
		}
	}
	for _, g := range disclosures {
		cause, ok := pending[g.ID]
		if !ok || cause != g.Cause {
			return incomplete, errors.New("gap does not match a unique blocked check")
		}
		for _, field := range []string{g.Work, g.Alternatives, g.Conclusions, g.Confidence, g.Uncertainty, g.Resolution} {
			if strings.TrimSpace(field) == "" {
				return incomplete, fmt.Errorf("incomplete disclosure for %s", g.ID)
			}
		}
		delete(pending, g.ID)
	}
	if len(pending) != 0 {
		return incomplete, errors.New("missing gap disclosure")
	}
	if len(disclosures) != 0 {
		return completeWithLimitations, nil
	}
	return released, nil
}
