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
	StreamBytes  = 16 << 20 // Responses API wire bytes.
	ChatBytes    = 16 << 20 // Chat Completions content across all deltas.
	RequestBytes = 16 << 20 // Serialized JSON at the client and relay.

	// The stub counts serialized request bytes as its context units.
	ContextCapacity  = 64 << 10
	ContextPercent   = 80
	StubRequestBytes = ContextCapacity * ContextPercent / 100
)

// Snapshot adds practice limits to the shared timing and transport policy.
func Snapshot(item, assessment, firstOutput time.Duration, turns int, chat bool) map[string]int {
	m := Common(firstOutput, chat)
	m["case_seconds"] = int(assessment / time.Second)
	duration(m, "item", item)
	m["command_seconds"] = int(Command / time.Second)
	m["long_command_seconds"] = int(LongCommand / time.Second)
	m["turns"], m["calls"], m["repeats"] = turns, Calls, Repeats
	m["attempts"], m["reviews"] = Attempts, Reviews
	m["preview_bytes"], m["preview_lines"] = PreviewBytes, PreviewLines
	m["context_capacity"], m["context_percent"] = ContextCapacity, ContextPercent
	return m
}

// Common records whole seconds or finer overrides without rounding.
func Common(firstOutput time.Duration, chat bool) map[string]int {
	m := map[string]int{
		"connection_seconds": int(Connection / time.Second),
		"inactivity_seconds": int(Inactivity / time.Second),
		"event_bytes":        EventBytes,
	}
	if chat {
		m["chat_content_bytes"] = ChatBytes
	} else {
		m["stream_bytes"] = StreamBytes
	}
	duration(m, "first_output", firstOutput)
	return m
}

func duration(m map[string]int, key string, d time.Duration) {
	if d%time.Second == 0 {
		m[key+"_seconds"] = int(d / time.Second)
	} else {
		m[key+"_ns"] = int(d)
	}
}
