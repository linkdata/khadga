package assessment

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/linkdata/khadga/skills/dfir-investigation"
)

const assignSchema = `{
 "type":"function","name":"assign",
 "description":"Delegate one evidence check or the writing of one report finding to a fresh investigator. Include the question, scope, relevant paths or exports and where to stop. It has run and shares /work, but no chat history. For writing, name the output file. Call review separately for a critic.",
 "parameters":{"type":"object","properties":{"question":{"type":"string"}},"required":["question"],"additionalProperties":false}
}`

func (s *triageCheckpoint) onAssignment() bool {
	return s.Parent != nil && s.Parent.Assignment != ""
}

func (s *triageCheckpoint) canAssign() bool {
	return !s.Mapping && s.Parent == nil && s.Bindings.Brief == hash("")
}

func (r *triageRun) assignmentPrompt(raw string) (string, error) {
	var q struct {
		Question string `json:"question"`
	}
	if !r.canAssign() || json.Unmarshal([]byte(raw), &q, json.RejectUnknownMembers(true)) != nil || !nonblank(q.Question) {
		return "", errors.New("assign requires a single question from the lead investigator")
	}
	prompt := r.taskPrompt(investigation.Item + "\nQuestion from the lead investigator\n" + q.Question)
	body, err := r.model.Request(triageHistory(prompt), []jsontext.Value{jsontext.Value(runSchema)}, "")
	if err != nil || len(body) > maxRequestBytes || estimateTokens(string(body)) > inputLimit(r.Limits["context_tokens"]) {
		return "", errors.New("assignment exceeds the model context or request size, send a smaller question")
	}
	return prompt, nil
}

func (r *triageRun) returnAssignment() error {
	p := r.Parent
	r.Intent = p.Call
	header := fmt.Sprintf("Assignment session %d.", r.Triage.Session)
	if p.FirstExport <= r.Triage.Executions {
		header += fmt.Sprintf(" New exports turn-%03d.out through turn-%03d.out.", p.FirstExport, r.Triage.Executions)
	}
	return r.returnToAnalyst("assign", p.CallID, header, p.Answer, " Answer omitted for space. Check the working notes and saved exports.")
}
