// Package limits defines the trusted defaults for the synthetic runbook.
package limits

import "time"

const (
	Connection  = 30 * time.Second
	FirstOutput = time.Hour
	Inactivity  = 10 * time.Minute
	Command     = 15 * time.Minute
	LongCommand = 4 * time.Hour
	Item        = 4 * time.Hour
	HeavyItem   = 12 * time.Hour
	Case        = 48 * time.Hour

	Turns    = 32
	Calls    = 64
	Repeats  = 3
	Attempts = 2
	Reviews  = 2

	PreviewBytes = 16 << 10
	PreviewLines = 200
	EventBytes   = 1 << 20
	StreamBytes  = 16 << 20

	// The stub counts serialized request bytes as its context units.
	ContextCapacity = 64 << 10
	ContextPercent  = 80
)

// Snapshot records the effective policy alongside the absolute deadlines.
// Preserve the original seconds fields for whole-second limits and
// record finer overrides in nanoseconds without rounding.
func Snapshot(item, assessment, firstOutput time.Duration, turns int) map[string]int {
	m := map[string]int{
		"connection_seconds":   int(Connection / time.Second),
		"inactivity_seconds":   int(Inactivity / time.Second),
		"command_seconds":      int(Command / time.Second),
		"long_command_seconds": int(LongCommand / time.Second),
		"case_seconds":         int(assessment / time.Second),
		"turns":                turns,
		"calls":                Calls,
		"repeats":              Repeats,
		"attempts":             Attempts,
		"reviews":              Reviews,
		"preview_bytes":        PreviewBytes,
		"preview_lines":        PreviewLines,
		"event_bytes":          EventBytes,
		"stream_bytes":         StreamBytes,
		"context_capacity":     ContextCapacity,
		"context_percent":      ContextPercent,
	}
	for key, d := range map[string]time.Duration{"first_output": firstOutput, "item": item} {
		if d%time.Second == 0 {
			m[key+"_seconds"] = int(d / time.Second)
		} else {
			m[key+"_ns"] = int(d)
		}
	}
	return m
}
