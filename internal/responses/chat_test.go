package responses

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"

	"github.com/linkdata/khadga/internal/limits"
)

const (
	chatDone   = "data: [DONE]\n\n"
	chatUsage  = `data: {"id":"r","choices":[],"usage":{"prompt_tokens":42,"completion_tokens":17,"completion_tokens_details":{"reasoning_tokens":8}}}` + "\n\n"
	chatFinish = `data: {"id":"r","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}` + "\n\n"
	chatStop   = `data: {"id":"r","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}` + "\n\n"
)

func chatDelta(delta string) string {
	return `data: {"id":"r","choices":[{"index":0,"delta":` + delta + `,"finish_reason":null}]}` + "\n\n"
}

func chatUsageChoice(delta string) string {
	return strings.Replace(chatUsage, "[]", `[{"index":0,"delta":`+delta+`,"finish_reason":null}]`, 1)
}

func checkChatJSON(t *testing.T, data jsontext.Value, expected string) {
	t.Helper()
	got, want := data.Clone(), jsontext.Value(expected)
	if got.Canonicalize() != nil || want.Canonicalize() != nil || string(got) != string(want) {
		t.Errorf("got %s, want %s", data, expected)
	}
}

func TestChatTextRequest(t *testing.T) {
	client := Chat{New("http://stub.invalid", "stub", transportFailure{io.EOF})}
	for _, effort := range []string{"", "max"} {
		client.ReasoningEffort = effort
		body, err := client.TextRequest("Review.\nUntrusted output.")
		if err != nil {
			t.Fatal(err)
		}
		want := `{"model":"stub","messages":[{"role":"user","content":"Review.\nUntrusted output."}],
			"stream":true,"store":false,"stream_options":{"include_usage":true}`
		if effort != "" {
			want += `,"reasoning_effort":"max"`
		}
		checkChatJSON(t, body, want+"}")
	}
	if body, err := client.TextRequest("  "); err == nil || body != nil {
		t.Fatal("accepted a blank review")
	}
}

func TestChatDecisionRequest(t *testing.T) {
	input := []jsontext.Value{
		jsontext.Value(`{"role":"user","content":"Start."}`),
		jsontext.Value(`{"type":"function_call","call_id":"c","name":"read","arguments":"{}","reasoning_content":"first"}`),
		jsontext.Value(`{"type":"function_call_output","call_id":"c","output":"untrusted\nresult"}`),
	}
	tools := []jsontext.Value{jsontext.Value(`{"type":"function","name":"read"}`)}
	sent := make(chan []byte, 2)
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		sent <- got
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, chatDelta(`{"content":"ok"}`)+chatStop+chatDone)
	}))
	client := Chat{New(server.URL, "stub", server.Client().Transport)}
	client.ReasoningEffort = "max"
	var stats []Stats
	if err := client.Measure(limits.StubRequestBytes, func(s Stats) { stats = append(stats, s) }); err != nil {
		t.Fatal(err)
	}
	const decision = "Return a decision."
	base, err := client.Request(input, tools, decision)
	if err != nil {
		t.Fatal(err)
	}
	input[0] = jsontext.Value(`{"content":"Start.","role":"user"}`)
	if replay, err := client.Request(input, tools, decision); err != nil || !bytes.Equal(base, replay) {
		t.Fatalf("rebuilding the same request changed its digest: %v", err)
	}
	checkChatJSON(t, base, `{"model":"stub","reasoning_effort":"max","tool_choice":"none","parallel_tool_calls":false,
		"messages":[{"role":"user","content":"Start."},{"role":"assistant","content":"","reasoning_content":"first",
		"tool_calls":[{"id":"c","type":"function","function":{"name":"read","arguments":"{}"}}]},
		{"role":"tool","tool_call_id":"c","content":"untrusted\nresult"},{"role":"user","content":"Return a decision."}],
		"tools":[{"type":"function","function":{"name":"read"}}],"stream":true,"store":false,"stream_options":{"include_usage":true}}`)
	body, err := client.Request(input, tools, decision+strings.Repeat("x", 52428-len(base)))
	if err != nil || len(body) != 52428 {
		t.Fatalf("request size %d, %v", len(body), err)
	}
	if out, err := client.Send(t.Context(), body); err != nil || len(out) != 1 {
		t.Fatalf("exact limit: %s, %v", out, err)
	}
	over, err := client.Request(input, tools, decision+strings.Repeat("x", 52429-len(base)))
	if err != nil || len(over) != 52429 {
		t.Fatalf("request size %d, %v", len(over), err)
	}
	if _, err := client.Send(t.Context(), over); !errors.Is(err, ErrContextLimit) {
		t.Fatalf("oversized request: %v", err)
	}
	if len(sent) != 1 || !bytes.Equal(<-sent, body) {
		t.Fatal("wire body differs from measured request")
	}
	if len(stats) != 2 || stats[0].RequestBytes != len(body) || stats[1].RequestBytes != len(over) {
		t.Fatalf("stats %+v", stats)
	}
}

func TestChatToolReplay(t *testing.T) {
	const (
		user      = `{"role":"user","content":"Read both ranges and write x."}`
		readTool  = `"name":"read","strict":true,"parameters":{"type":"object"}`
		writeTool = `"name":"write","strict":true,"parameters":{"type":"object"}`
		readArgs  = `"{\"path\":\"b\",\"offset\":0}"`
		readCall  = `{"type":"function_call","call_id":"a","name":"read","arguments":` + readArgs + `,"chat_text":"Reading","reasoning_content":"first"}`
		readBack  = user + `,{"role":"assistant","content":"Reading","reasoning_content":"first","tool_calls":[{"id":"a","type":"function","function":{"name":"read","arguments":` + readArgs + `}}]},{"role":"tool","tool_call_id":"a","content":"x, next 1"}`
		nextArgs  = `"{\"path\":\"b\",\"offset\":1}"`
		nextCall  = `{"type":"function_call","call_id":"b","name":"read","arguments":` + nextArgs + `,"reasoning_content":"next"}`
		nextBack  = readBack + `,{"role":"assistant","content":"","reasoning_content":"next","tool_calls":[{"id":"b","type":"function","function":{"name":"read","arguments":` + nextArgs + `}}]},{"role":"tool","tool_call_id":"b","content":"y, end"}`
		args      = `"{\"path\":\"a\",\"content\":\"x\"}"`
		call      = `{"type":"function_call","call_id":"c","name":"write","arguments":` + args + `,"chat_text":"Writing","reasoning_content":"<think>plan"}`
		replay    = nextBack + `,{"role":"assistant","content":"Writing","reasoning_content":"<think>plan","tool_calls":[{"id":"c","type":"function","function":{"name":"write","arguments":` + args + `}}]},{"role":"tool","tool_call_id":"c","content":"written"}`
		answer    = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"<think>x</think>Done."}]}`
	)
	first := chatDelta(`{"content":"Reading","reasoning_content":"first"}`) +
		chatDelta(`{"tool_calls":[{"index":0,"id":"a","type":"function","function":{"name":"read","arguments":"{\"path\":\"b\",\"off"}}]}`) +
		chatDelta(`{"tool_calls":[{"index":0,"function":{"arguments":"set\":0}"}}]}`) +
		chatFinish + chatUsage + chatDone
	next := chatDelta(`{"reasoning_content":"next"}`) +
		chatDelta(`{"tool_calls":[{"index":0,"id":"b","type":"function","function":{"name":"read","arguments":`+nextArgs+`}}]}`) +
		chatFinish + chatUsage + chatDone
	write := ": keepalive\r\n\r\nevent: message\r\n" + chatDelta(`{"role":"assistant","content":null}`) +
		chatDelta(`{"reasoning_content":"<think>"}`) + chatDelta(`{"reasoning_content":"plan"}`) +
		chatDelta(`{"content":"Writing"}`) +
		chatDelta(`{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"write","arguments":"{\"path\":\"a\","}}]}`) +
		chatDelta(`{"tool_calls":[{"index":0,"function":{"arguments":"\"content\":\"x\"}"}}]}`) +
		chatFinish + chatUsageChoice("{}") + chatDone
	final := chatDelta(`{"content":"<thi"}`) + chatDelta(`{"content":"nk>x</think>Done."}`) +
		chatStop + strings.Replace(chatUsage, "42", "73", 1) + chatDone
	turns := []struct {
		messages, wire, want, result string
		input, reasoning, tags       int
	}{
		{user, first, readCall, `{"type":"function_call_output","call_id":"a","output":"x, next 1"}`, 42, 1, 0},
		{readBack, next, nextCall, `{"type":"function_call_output","call_id":"b","output":"y, end"}`, 42, 1, 0},
		{nextBack, write, call, `{"type":"function_call_output","call_id":"c","output":"written"}`, 42, 1, 0},
		{replay, final, answer, "", 73, 0, 2},
	}
	var requests atomic.Int32
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.RequestURI != "/v1/chat/completions" || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "text/event-stream" {
			t.Error("unexpected chat request")
		}
		turn := turns[requests.Add(1)-1]
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		checkChatJSON(t, data, `{"model":"stub","parallel_tool_calls":false,"messages":[`+turn.messages+`],"tools":[{"type":"function","function":{`+readTool+`}},{"type":"function","function":{`+writeTool+`}}],"stream":true,"store":false,"stream_options":{"include_usage":true}}`)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, turn.wire)
	}))
	client := Chat{New(server.URL, "stub", server.Client().Transport)}
	var stats []Stats
	if err := client.Measure(4096, func(s Stats) { stats = append(stats, s) }); err != nil {
		t.Fatal(err)
	}
	input := []jsontext.Value{jsontext.Value(user)}
	tools := []jsontext.Value{jsontext.Value(`{"type":"function",` + readTool + `}`), jsontext.Value(`{"type":"function",` + writeTool + `}`)}
	for turn, tc := range turns {
		output, err := client.Turn(t.Context(), input, tools)
		if err != nil || len(output) != 1 {
			t.Fatalf("turn %d: %s, %v", turn, output, err)
		}
		checkChatJSON(t, output[0], tc.want)
		if tc.result != "" {
			input = append(input, output[0], jsontext.Value(tc.result))
		}
	}
	if int(requests.Load()) != len(turns) || len(stats) != len(turns) {
		t.Fatalf("got %d requests and %d summaries", requests.Load(), len(stats))
	}
	for i, want := range turns {
		s := stats[i]
		if s.StreamBytes != len(want.wire) || s.RequestBytes == 0 || s.Disconnect ||
			s.InputTokens != want.input || s.OutputTokens != 17 || s.ReasoningTokens != 8 ||
			s.ReasoningItems != want.reasoning || s.ThinkTags != want.tags {
			t.Fatalf("turn %d: %+v", i, s)
		}
	}
}

func TestReadChatLimits(t *testing.T) {
	final := chatDelta(`{"content":"ok"}`) + chatStop + chatDone
	comment := ":" + strings.Repeat("x", limits.EventBytes-3) + "\n\n"
	wire := strings.Repeat(comment, limits.StreamBytes/limits.EventBytes) + final
	var stats Stats
	got, err := readChat(strings.NewReader(wire), func() {}, &stats)
	if err != nil || len(got) != 1 || stats.Disconnect || stats.StreamBytes != len(wire) || stats.MaxEventBytes != limits.EventBytes {
		t.Fatalf("wire overhead counted as content: %v, stats %+v", err, stats)
	}
	if got, err := readChat(strings.NewReader(":"+comment+final), func() {}, nil); got != nil || !errors.Is(err, ErrEventLimit) {
		t.Fatalf("oversized event: got %s, %v", got, err)
	}
}

func TestChatContentBudget(t *testing.T) {
	// Leave four bytes for the call ID, name and arguments.
	const size = limits.EventBytes / 2
	block := strings.Repeat("x", size)
	prefix := strings.Repeat(chatDelta(`{"reasoning_content":"`+block+`"}`), limits.ChatBytes/size-1) +
		chatDelta(`{"content":"`+block[:size-4]+`"}`) +
		chatDelta(`{"tool_calls":[{"index":0,"type":"function","id":"c","function":{"name":"f","arguments":"{"}}]}`)
	for _, extra := range []string{"", " "} {
		end := chatDelta(`{"tool_calls":[{"index":0,"id":"c","function":{"name":"f","arguments":"` + extra + `}"}}]}`)
		got, err := readChat(io.MultiReader(strings.NewReader(prefix), strings.NewReader(end+chatFinish+chatDone)), func() {}, nil)
		if extra == "" && (err != nil || len(got) != 1) || extra != "" && (err != ErrChatLimit || got != nil) {
			t.Fatalf("extra bytes %d: %d items, %v", len(extra), len(got), err)
		}
	}
}

func TestReadChatProgress(t *testing.T) {
	// Role metadata, keepalives and empty deltas cannot mask stalls. Tool
	// identity and reasoning are useful progress even before argument text.
	wire := ": ping\n\n" + chatDelta(`{"role":"assistant"}`) + chatDelta(`{"content":""}`) +
		chatDelta(`{"reasoning_content":"plan"}`) +
		chatDelta(`{"tool_calls":[{"index":0,"type":"function","id":"c","function":{"name":"write"}}]}`) +
		chatDelta(`{"tool_calls":[{"index":0,"id":"c","function":{"name":"write"}}]}`) +
		chatDelta(`{"tool_calls":[{"index":0,"function":{"arguments":"{}"}}]}`) +
		chatFinish + chatDone
	updates := 0
	got, err := readChat(iotest.OneByteReader(strings.NewReader(wire)), func() { updates++ }, nil)
	if err != nil || len(got) != 1 || updates != 5 {
		t.Fatalf("got %s, %v, %d progress updates", got, err, updates)
	}
}

func TestChatRejectsInvalidReplay(t *testing.T) {
	client := Chat{New("http://stub.invalid", "stub", transportFailure{io.EOF})}
	user := jsontext.Value(`{"role":"user","content":"Write x."}`)
	call := jsontext.Value(`{"type":"function_call","call_id":"c1","name":"write","arguments":"{}"}`)
	result := jsontext.Value(`{"type":"function_call_output","call_id":"c1","output":"written"}`)
	tool := jsontext.Value(`{"type":"function","name":"write"}`)
	for _, tc := range []struct {
		name         string
		input, tools []jsontext.Value
	}{
		{"missing prompt", nil, []jsontext.Value{tool}},
		{"wrong role", []jsontext.Value{call}, []jsontext.Value{tool}},
		{"missing tool", []jsontext.Value{user}, nil},
		{"unnamed tool", []jsontext.Value{user}, []jsontext.Value{jsontext.Value(`{"type":"function"}`)}},
		{"duplicate tool", []jsontext.Value{user}, []jsontext.Value{tool, tool}},
		{"wrong tool type", []jsontext.Value{user}, []jsontext.Value{jsontext.Value(`{"type":"other"}`)}},
		{"unavailable tool", []jsontext.Value{user, call, result}, []jsontext.Value{jsontext.Value(`{"type":"function","name":"read"}`)}},
		{"missing tool result", []jsontext.Value{user, call}, []jsontext.Value{tool}},
		{"repeated call", []jsontext.Value{user, call, call}, []jsontext.Value{tool}},
		{"reused call ID", []jsontext.Value{user, call, result, call, result}, []jsontext.Value{tool}},
		{"missing output", []jsontext.Value{user, call, jsontext.Value(`{"type":"function_call_output","call_id":"c1"}`)}, []jsontext.Value{tool}},
		{"unrelated result", []jsontext.Value{user, call, jsontext.Value(`{"type":"function_call_output","call_id":"c2","output":"written"}`)}, []jsontext.Value{tool}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := client.Turn(t.Context(), tc.input, tc.tools)
			if got != nil || err == nil || errors.Is(err, ErrUnavailable) {
				t.Fatalf("got %s, %v", got, err)
			}
		})
	}
}

func TestReadChatReportsTokenLimit(t *testing.T) {
	wire := chatDelta(`{"content":"unfinished"}`) + strings.Replace(chatStop, "stop", "length", 1) + chatDone
	if out, err := readChat(strings.NewReader(wire), func() {}, nil); out != nil || err == nil || !strings.Contains(err.Error(), "token limit") {
		t.Fatalf("expected a token limit error with no accepted output, got %v, %v", out, err)
	}
}

func TestReadChatRejectsInvalidTurn(t *testing.T) {
	const part = `{"index":0,"id":"c","type":"function","function":{"name":"write","arguments":"{}"}}`
	call := chatDelta(`{"tool_calls":[` + part + `]}`)
	text := chatDelta(`{"content":"ok"}`)
	final := call + chatFinish + chatDone
	for name, wire := range map[string]string{
		"bare done":            chatDone,
		"missing done":         call + chatFinish,
		"partial done":         strings.TrimSuffix(final, "\n"),
		"missing finish":       call + chatDone,
		"wrong finish":         call + chatStop + chatDone,
		"missing call":         text + chatFinish + chatDone,
		"no answer":            chatDelta(`{"reasoning_content":"plan"}`) + chatStop + chatDone,
		"truncated generation": call + strings.Replace(chatFinish, "tool_calls", "length", 1) + chatDone,
		"invalid event":        "event: error\n" + final,
		"invalid JSON":         "data: {\n\n" + final,
		"error payload":        strings.Replace(final, `"id":"r"`, `"id":"r","error":{"message":"private"}`, 1),
		"duplicate key":        strings.Replace(final, `"id":"c"`, `"id":"c","id":"c"`, 1),
		"duplicate choice":     strings.Replace(final, `"choices":[`, `"choices":[{"index":0,"delta":{}},`, 1),
		"duplicate call":       strings.Replace(final, part, part+","+part, 1),
		"duplicate finish":     call + chatFinish + chatFinish + chatDone,
		"duplicate usage":      call + chatFinish + chatUsage + chatUsage + chatDone,
		"usage with text":      call + chatFinish + chatUsageChoice(`{"content":"more"}`) + chatDone,
		"usage with reasoning": call + chatFinish + chatUsageChoice(`{"reasoning_content":"more"}`) + chatDone,
		"usage with args":      call + chatFinish + chatUsageChoice(`{"tool_calls":[{"index":0,"function":{"arguments":"more"}}]}`) + chatDone,
		"usage with finish":    call + chatFinish + strings.Replace(chatUsageChoice("{}"), "null", `"tool_calls"`, 1) + chatDone,
		"usage wrong index":    call + chatFinish + strings.Replace(chatUsageChoice("{}"), `"index":0`, `"index":1`, 1) + chatDone,
		"late delta":           call + chatFinish + text + chatDone,
		"early usage":          chatUsage + final,
		"missing id":           strings.Replace(final, `"id":"r",`, "", 1),
		"changed id":           call + strings.Replace(chatFinish, `"r"`, `"s"`, 1) + chatDone,
		"missing choice index": strings.Replace(final, `"index":0,`, "", 1),
		"wrong choice index":   strings.Replace(final, `"index":0`, `"index":1`, 1),
		"wrong role":           chatDelta(`{"role":"user"}`) + final,
		"refusal":              chatDelta(`{"refusal":"no"}`) + final,
		"legacy call":          chatDelta(`{"function_call":{}}`) + final,
		"missing tool index":   strings.Replace(final, `"index":0,"id":"c"`, `"id":"c"`, 1),
		"wrong tool index":     strings.Replace(final, `"index":0,"id":"c"`, `"index":1,"id":"c"`, 1),
		"missing call id":      strings.Replace(final, `"id":"c",`, "", 1),
		"missing name":         strings.Replace(final, `"name":"write",`, "", 1),
		"missing args":         strings.Replace(final, `"arguments":"{}"`, `"arguments":""`, 1),
		"wrong type":           strings.Replace(final, `"type":"function"`, `"type":"other"`, 1),
		"changed call id":      chatDelta(`{"tool_calls":[{"index":0,"id":"other"}]}`) + final,
		"changed name":         chatDelta(`{"tool_calls":[{"index":0,"function":{"name":"other"}}]}`) + final,
		"changed type":         chatDelta(`{"tool_calls":[{"index":0,"type":"other"}]}`) + final,
	} {
		t.Run(name, func(t *testing.T) {
			var stats Stats
			got, err := readChat(iotest.OneByteReader(strings.NewReader(wire)), func() {}, &stats)
			disconnected := !strings.HasSuffix(wire, chatDone)
			if err == nil || got != nil || strings.Contains(err.Error(), "private") || stats.Disconnect != disconnected {
				t.Fatalf("got %s, %v, disconnect %t", got, err, stats.Disconnect)
			}
		})
	}
}

func TestCachedInputTokens(t *testing.T) {
	for value, want := range map[string]int{"0": 0, "35": 35, "null": -1, "-1": -1, "43": -1, `"bad"`: -1} {
		usage := strings.Replace(chatUsage, `"prompt_tokens":42`, `"prompt_tokens":42,"prompt_tokens_details":{"cached_tokens":`+value+`}`, 1)
		var s Stats
		_, err := readChat(strings.NewReader(chatDelta(`{"content":"ok"}`)+chatStop+usage+chatDone), func() {}, &s)
		if err != nil || s.InputTokens != 42 || s.OutputTokens != 17 || (s.CachedInputTokens == nil) != (want < 0) ||
			s.CachedInputTokens != nil && *s.CachedInputTokens != want {
			t.Fatalf("cached_tokens %s: %+v, %v", value, s, err)
		}
	}
	var s Stats
	s.completed(jsontext.Value(`{"input_tokens":42,"input_tokens_details":{"cached_tokens":32}}`), nil)
	if s.CachedInputTokens == nil || *s.CachedInputTokens != 32 || s.InputTokens != 42 {
		t.Fatal("missing Responses API cache count")
	}
}
