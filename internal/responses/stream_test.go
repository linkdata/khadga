package responses

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

const (
	streamCall  = `{"type":"function_call","id":"fc1","call_id":"c1","name":"write","arguments":"{\"path\":\"a\",\"content\":\"x\"}"}`
	streamAdded = `data: {"type":"response.output_item.added","output_index":0,"item":{"id":"fc1","type":"function_call","call_id":"c1","name":"write","arguments":""}}` + "\n\n"
	streamDelta = `data: {"type":"response.function_call_arguments.delta","output_index":0,"item_id":"fc1","delta":"{\"path\":\"a\","}` + "\n\n"
)

func completedEvent(output string) string {
	return `data: {"type":"response.completed","response":{"status":"completed","output":[` + output + `]}}` + "\n\n"
}

func TestReadStreamFragmented(t *testing.T) {
	const reason = `{"type":"reasoning","id":"r","summary":[],"encrypted_content":"opaque"}`
	wire := ": keepalive\r\n\r\n" +
		`data: {"type":"response.created"}` + "\n\n" +
		`data: {"type":"response.in_progress"}` + "\n\n" +
		streamAdded + streamDelta +
		`data: {"type":"response.reasoning_text.delta","item_id":"r","output_index":1,"delta":"thinking"}` + "\n\n" +
		"event: response.function_call_arguments.delta\r\n" +
		`data: {"type":"response.function_call_arguments.delta","output_index":0,` + "\r\n" +
		`data: "item_id":"fc1","delta":"\"content\":\"x\"}"}` + "\r\n\r\n" +
		`data: {"type":"response.function_call_arguments.done","output_index":0,"item_id":"fc1","arguments":"{\"path\":\"a\",\"content\":\"x\"}"}` + "\n\n" +
		`data: {"type":"response.output_item.done","output_index":0,"item":` + streamCall + "}\n\n" +
		completedEvent(streamCall+","+reason) + "data: [DONE]\n\n"
	updates := 0
	got, err := readStream(iotest.OneByteReader(strings.NewReader(wire)), func() { updates++ })
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || string(got[0]) != streamCall || string(got[1]) != reason {
		t.Fatalf("replayed output = %s", got)
	}
	if updates != 7 {
		t.Fatalf("got %d progress updates, want 7", updates)
	}
}

func TestReadStreamRejectsInvalidTurn(t *testing.T) {
	final := completedEvent(streamCall)
	for name, wire := range map[string]string{
		"missing completion": streamAdded + streamDelta,
		"truncated data":     final[:len(final)-4],
		"missing separator":  strings.TrimSuffix(final, "\n"),
		"bare done":          "data: [DONE]\n\n",
		"failed":             "data: {\"type\":\"response.failed\"}\n\n" + final,
		"cancelled":          "data: {\"type\":\"response.cancelled\"}\n\n" + final,
		"duplicate key":      strings.Replace(final, `"type":`, `"type":"x","type":`, 1),
		"trailing value":     strings.TrimSpace(final) + " {}\n\n",
		"SSE type mismatch":  "event: response.failed\n" + final,
		"wrong status":       strings.Replace(final, `"completed"`, `"incomplete"`, 1),
		"error":              strings.Replace(final, `"status"`, `"error":{},"status"`, 1),
		"partial item":       strings.Replace(final, `"id":`, `"status":"in_progress","id":`, 1),
		"duplicate index":    streamAdded + streamAdded + final,
		"duplicate item ID":  completedEvent(streamCall + "," + streamCall),
		"absent item":        strings.Replace(streamAdded, ":0", ":1", 1) + final,
		"changed item ID":    streamAdded + strings.Replace(streamDelta, "fc1", "fc2", 1) + final,
		"changed call ID":    streamAdded + strings.Replace(final, `"c1"`, `"c2"`, 1),
		"changed delta ID":   streamAdded + `data: {"type":"response.function_call_arguments.delta","output_index":0,"call_id":"c2","delta":""}` + "\n\n" + final,
		"text became call":   `data: {"type":"response.output_text.delta","output_index":0,"delta":"text"}` + "\n\n" + final,
		"changed name":       streamAdded + strings.Replace(final, "write", "other", 1),
		"partial arguments":  streamAdded + streamDelta + final,
		"conflicting done":   streamDelta + `data: {"type":"response.function_call_arguments.done","output_index":0,"arguments":"{}"}` + "\n\n" + final,
		"argument mismatch":  `data: {"type":"response.output_item.done","output_index":0,"item":` + streamCall + "}\n\n" + strings.Replace(final, "content", "text", 1),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := readStream(strings.NewReader(wire), nil)
			if err == nil || got != nil {
				t.Fatalf("got output %s and error %v", got, err)
			}
		})
	}
}

func TestReadStreamByteLimits(t *testing.T) {
	const oneMiB = 1 << 20
	comment := func(size int) string { return ":" + strings.Repeat("x", size-3) + "\n\n" }
	final := completedEvent(streamCall)
	prefix := strings.Repeat(comment(oneMiB), 15)
	for _, delta := range []int{-1, 0, 1} {
		check := func(wire io.Reader, limit error) {
			t.Helper()
			got, err := readStream(wire, nil)
			if delta <= 0 {
				if err != nil || len(got) != 1 || string(got[0]) != streamCall {
					t.Fatalf("%v at offset %d: got %d items, %v", limit, delta, len(got), err)
				}
			} else if !errors.Is(err, limit) || got != nil {
				t.Fatalf("got %d items and %v, want no items and %v", len(got), err, limit)
			}
		}
		// In the first stream, padding shares an event with the completed
		// call. In the second, each comment occupies a separate event.
		pad := oneMiB - len(final) + delta
		check(strings.NewReader(":"+strings.Repeat("x", pad-2)+"\n"+final), ErrEventLimit)
		check(io.MultiReader(strings.NewReader(prefix), strings.NewReader(comment(pad)+final)), ErrStreamLimit)
	}
}
