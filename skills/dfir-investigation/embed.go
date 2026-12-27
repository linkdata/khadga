// Package investigation supplies the trusted offline examination method.
package investigation

import "embed"

//go:embed SKILL.md checklist.md steps/*.md references/*.md
var Files embed.FS

//go:embed steps/critic.md
var Critic string

//go:embed checklist.md
var Checklist string

//go:embed steps/targets.md
var Targets string

//go:embed steps/target-critic.md
var TargetCritic string

//go:embed steps/questions.md
var Questions string

//go:embed steps/item.md
var Item string
