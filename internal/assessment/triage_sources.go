package assessment

import (
	"slices"
	"strings"
)

// Mount the trusted guides only when requested.
func (q triageRequest) readsGuide() bool {
	return slices.ContainsFunc(q.Args, func(arg string) bool {
		return strings.Contains(arg, "/skills/dfir-investigation") || strings.Contains(arg, "/skills/findings-report")
	})
}

const runReminder = `Call run with an available program and an array of strings, e.g. {"program":"bash","args":["-c","pwd"]}. The only optional fields are start and match. Use review for feedback.`
