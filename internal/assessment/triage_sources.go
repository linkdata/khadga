package assessment

import "strings"

// Mount the trusted guides only when requested.
func (q triageRequest) readsGuide() bool {
	return strings.Contains(q.Command, "/skills/dfir-investigation") || strings.Contains(q.Command, "/skills/findings-report")
}

const runReminder = `Call run with a Bash command, e.g. {"command":"pwd"}. Khadga supplies bash -o pipefail -c. The only optional fields are start and match. Use review for feedback.`
