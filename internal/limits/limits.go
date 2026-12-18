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
// Duration fields use seconds so the private run record is readable.
func Snapshot(item, assessment time.Duration) map[string]int {
	return map[string]int{
		"connection_seconds":   int(Connection / time.Second),
		"first_output_seconds": int(FirstOutput / time.Second),
		"inactivity_seconds":   int(Inactivity / time.Second),
		"command_seconds":      int(Command / time.Second),
		"long_command_seconds": int(LongCommand / time.Second),
		"item_seconds":         int(item / time.Second),
		"case_seconds":         int(assessment / time.Second),
		"turns":                Turns,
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
}
