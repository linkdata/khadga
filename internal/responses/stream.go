package responses

import (
	"bufio"
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/linkdata/khadga/internal/limits"
)

var (
	ErrEventLimit  = errors.New("SSE event size limit exceeded")
	ErrStreamLimit = errors.New("model stream size limit exceeded")
)

type streamEvent struct {
	Type      string     `json:"type"`
	Index     *int       `json:"output_index"`
	ItemID    string     `json:"item_id"`
	CallID    string     `json:"call_id"`
	Name      string     `json:"name"`
	Item      streamItem `json:"item"`
	Delta     *string    `json:"delta"`
	Arguments *string    `json:"arguments"`
	Text      string     `json:"text"`
	Refusal   string     `json:"refusal"`
	Part      textPart   `json:"part"`
	Response  struct {
		ID         string           `json:"id"`
		Status     string           `json:"status"`
		Output     []jsontext.Value `json:"output"`
		Usage      jsontext.Value   `json:"usage"`
		Error      *jsontext.Value  `json:"error"`
		Incomplete *jsontext.Value  `json:"incomplete_details"`
	} `json:"response"`
}

type textPart struct {
	Text    string `json:"text"`
	Refusal string `json:"refusal"`
}

type streamItem struct {
	ID        string     `json:"id"`
	Type      string     `json:"type"`
	Status    string     `json:"status"`
	CallID    string     `json:"call_id"`
	Name      string     `json:"name"`
	Arguments string     `json:"arguments"`
	Content   []textPart `json:"content"`
	Summary   []textPart `json:"summary"`
	Encrypted string     `json:"encrypted_content"`
}

// Text, reasoning and tool-call identifiers count as model output.
// A bare item ID or status does not refresh the timer.
func (item streamItem) meaningful() bool {
	if item.Type == "function_call" {
		return item.CallID != "" || item.Name != "" || item.Arguments != ""
	}
	for _, parts := range [][]textPart{item.Content, item.Summary} {
		for _, part := range parts {
			if part != (textPart{}) {
				return true
			}
		}
	}
	return item.Encrypted != ""
}

type frames struct {
	body   *io.LimitedReader
	reader *bufio.Reader
	stats  *Stats
}

func newFrames(r io.Reader, stats *Stats, wireLimit int64) frames {
	var body *io.LimitedReader
	if wireLimit > 0 {
		body = &io.LimitedReader{R: r, N: wireLimit}
		r = body
	}
	return frames{body: body, reader: bufio.NewReaderSize(r, limits.EventBytes), stats: stats}
}

// Count wire bytes, including comments and framing. Only a blank line
// terminates an event, even when the last data line looks like complete JSON.
func (f frames) next() (string, []byte, error) {
	stats := f.stats
	var name string
	var data []byte
	size := 0
	for {
		line, err := f.reader.ReadSlice('\n')
		size += len(line)
		if stats != nil {
			stats.StreamBytes += len(line)
			stats.MaxEventBytes = max(stats.MaxEventBytes, size)
		}
		if err == bufio.ErrBufferFull || size > limits.EventBytes {
			return "", nil, ErrEventLimit
		}
		if err == io.EOF && f.body != nil && f.body.N == 0 {
			return "", nil, ErrStreamLimit
		}
		if err != nil {
			if stats != nil {
				stats.Disconnect = disconnected(err)
			}
			return "", nil, err
		}
		line = bytes.TrimSuffix(line[:len(line)-1], []byte("\r"))
		if len(line) == 0 {
			if len(bytes.TrimSpace(data)) == 0 {
				size, name, data = 0, "", nil
				continue
			}
			return name, data, nil
		}
		key, value, _ := bytes.Cut(line, []byte(":"))
		value = bytes.TrimPrefix(value, []byte(" "))
		switch string(key) {
		case "event":
			name = string(value)
		case "data":
			data = append(data, value...)
			data = append(data, '\n')
		}
	}
}

func (f frames) nextEvent() (streamEvent, error) {
	var e streamEvent
	name, data, err := f.next()
	if err != nil {
		return e, err
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("[DONE]")) {
		return e, errors.New("[DONE] before response.completed")
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return e, fmt.Errorf("invalid SSE data: %w", err)
	}
	if e.Type == "" || (name != "" && name != "message" && name != e.Type) {
		return e, errors.New("missing or inconsistent SSE event type")
	}
	return e, nil
}

// Keep deltas provisional. Only the complete response is eligible for
// replay or dispatch, and it must agree with every streamed call.
func readStream(r io.Reader, progress func()) ([]jsontext.Value, error) {
	return readMeasuredStream(r, progress, nil)
}

func readMeasuredStream(r io.Reader, progress func(), stats *Stats) ([]jsontext.Value, error) {
	stream := newFrames(r, stats, limits.StreamBytes)
	items := make(map[int]*partialItem)
	var responseID string
	for {
		e, err := stream.nextEvent()
		if err != nil {
			return nil, fmt.Errorf("stream ended before response.completed: %w", err)
		}
		if !bind(&responseID, e.Response.ID) {
			return nil, errors.New("response ID changed during stream")
		}
		if e.Response.Error != nil || e.Response.Incomplete != nil {
			return nil, errors.New("failed or incomplete model response")
		}
		switch e.Type {
		case "ping", "response.created", "response.in_progress", "response.queued":
			continue
		case "response.completed":
			// Synchronize with a timer that may have just fired before
			// accepting a terminal event arriving at the deadline.
			if progress != nil {
				progress()
			}
			if e.Response.Status != "completed" || len(e.Response.Output) == 0 {
				return nil, errors.New("unsuccessful or empty response.completed")
			}
			if err := checkOutput(items, e.Response.Output); err != nil {
				return nil, err
			}
			if stats != nil {
				stats.completed(e.Response.Usage, e.Response.Output)
			}
			return e.Response.Output, nil
		case "error", "response.error", "response.failed", "response.incomplete", "response.cancelled", "response.canceled":
			return nil, fmt.Errorf("model stream failed: %s", e.Type)
		}
		if e.Index == nil || *e.Index < 0 {
			return nil, errors.New("missing or invalid output_index")
		}
		i := *e.Index
		if items[i] == nil {
			items[i] = &partialItem{}
		}
		meaningful, err := items[i].consume(e)
		if err != nil {
			return nil, fmt.Errorf("output %d: %w", i, err)
		}
		if meaningful && progress != nil {
			progress()
		}
	}
}

func checkOutput(items map[int]*partialItem, output []jsontext.Value) error {
	for i := range items {
		if i >= len(output) {
			return errors.New("streamed item missing from response.completed")
		}
	}
	ids := make(map[string]bool)
	for i, raw := range output {
		var item streamItem
		if err := json.Unmarshal(raw, &item); err != nil {
			return fmt.Errorf("output %d: %w", i, err)
		}
		if item.ID != "" {
			if ids[item.ID] {
				return errors.New("duplicate output item ID")
			}
			ids[item.ID] = true
		}
		if err := items[i].complete(item); err != nil {
			return fmt.Errorf("output %d: %w", i, err)
		}
	}
	return nil
}

type partialItem struct {
	item           streamItem
	args           strings.Builder
	argsDone, done bool
}

func (p *partialItem) complete(item streamItem) error {
	if item.Type == "" || (item.Status != "" && item.Status != "completed") {
		return errors.New("incomplete output item")
	}
	if p == nil {
		return nil
	}
	prev := p.item
	if (prev.ID != "" && prev.ID != item.ID) || (prev.Type != "" && prev.Type != item.Type) ||
		(prev.CallID != "" && prev.CallID != item.CallID) || (prev.Name != "" && prev.Name != item.Name) {
		return errors.New("output item identity changed")
	}
	p.done, p.item = true, item
	return p.finishArgs(item.Arguments)
}

func (p *partialItem) finishArgs(args string) error {
	if p.args.Len() == 0 && !p.argsDone {
		p.args.WriteString(args)
	}
	if p.args.String() != args {
		return errors.New("conflicting arguments")
	}
	p.argsDone = true
	return nil
}

// Intermediate events may omit identifiers. Once observed, their values
// must stay fixed and be present on the complete item.
func bind(field *string, value string) bool {
	if *field == "" {
		*field = value
	}
	return value == "" || *field == value
}

func (p *partialItem) consume(e streamEvent) (bool, error) {
	if p.done || !bind(&p.item.ID, e.ItemID) || !bind(&p.item.CallID, e.CallID) || !bind(&p.item.Name, e.Name) {
		return false, errors.New("unexpected event for output item")
	}
	switch e.Type {
	case "response.output_item.added":
		if e.Item.Status != "" && e.Item.Status != "in_progress" && e.Item.Status != "completed" {
			return false, errors.New("unsuccessful output item")
		}
		if p.item.Type != "" || e.Item.Type == "" || !bind(&p.item.ID, e.Item.ID) ||
			!bind(&p.item.CallID, e.Item.CallID) || !bind(&p.item.Name, e.Item.Name) {
			return false, errors.New("duplicate or invalid output item")
		}
		p.item.Type = e.Item.Type
		p.args.WriteString(e.Item.Arguments)
		return e.Item.meaningful(), nil
	case "response.output_item.done":
		return e.Item.meaningful(), p.complete(e.Item)
	case "response.content_part.added", "response.content_part.done", "response.refusal.delta", "response.refusal.done",
		"response.output_text.delta", "response.output_text.done", "response.reasoning_text.delta", "response.reasoning_text.done",
		"response.reasoning_summary_part.added", "response.reasoning_summary_part.done",
		"response.reasoning_summary_text.delta", "response.reasoning_summary_text.done":
		kind := "message"
		if strings.HasPrefix(e.Type, "response.reasoning_") {
			kind = "reasoning"
		}
		if !bind(&p.item.Type, kind) || strings.HasSuffix(e.Type, ".delta") != (e.Delta != nil) {
			return false, errors.New("invalid text event")
		}
		if e.Delta != nil {
			return *e.Delta != "", nil
		}
		return e.Text != "" || e.Refusal != "" || e.Part != (textPart{}), nil
	case "response.function_call_arguments.delta", "response.function_call_arguments.done":
		if p.argsDone || !bind(&p.item.Type, "function_call") {
			return false, errors.New("unexpected arguments")
		}
		if e.Type == "response.function_call_arguments.delta" && e.Delta != nil && e.Arguments == nil {
			p.args.WriteString(*e.Delta)
			return *e.Delta != "", nil
		}
		if e.Type == "response.function_call_arguments.done" && e.Arguments != nil && e.Delta == nil {
			return true, p.finishArgs(*e.Arguments)
		}
		return false, errors.New("missing arguments or delta")
	default:
		return false, errors.New("unsupported stream event")
	}
}
