// Package findings supplies the trusted writing and review instructions.
package findings

import _ "embed"

//go:embed SKILL.md
var Skill string

//go:embed report-template.md
var Template string
