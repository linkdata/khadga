package synthetic

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"

	"github.com/linkdata/khadga/internal/limits"
)

const (
	modelID   = "synthetic"
	callID    = "call_synthetic"
	reasoning = `{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"opaque"}`
	answer    = `{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Done."}]}`
)

// Both scenarios claim success. Only one supplies the requested export.
type stub struct {
	omit   bool
	id     string
	effort string
}

func (s stub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.id == "" {
		s.id = modelID
	}
	var req struct {
		Model     string           `json:"model"`
		Input     []jsontext.Value `json:"input"`
		Store     *bool            `json:"store"`
		Stream    bool             `json:"stream"`
		Reasoning struct {
			Effort string `json:"effort"`
		} `json:"reasoning"`
	}
	if r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/responses" ||
		r.Header.Get("Authorization") != "" || r.Header.Get("Content-Type") != "application/json" ||
		json.UnmarshalRead(http.MaxBytesReader(w, r.Body, limits.ContextCapacity), &req) != nil ||
		req.Model != s.id || req.Reasoning.Effort != s.effort || !req.Stream || req.Store == nil || *req.Store {
		http.Error(w, "expected a keyless streamed Responses request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	switch {
	case len(req.Input) == 1 && s.omit:
		complete(w, answer)
	case len(req.Input) == 1:
		call := streamWrite(w)
		complete(w, reasoning+","+call)
	case !s.omit && len(req.Input) == 4:
		var result struct {
			Type   string `json:"type"`
			CallID string `json:"call_id"`
			Output string `json:"output"`
		}
		if json.Unmarshal(req.Input[3], &result) == nil && result.Type == "function_call_output" &&
			result.CallID == callID && result.Output == "written" {
			complete(w, answer)
			return
		}
		fallthrough
	default:
		http.Error(w, "unexpected tool history", http.StatusBadRequest)
	}
}

// Split the JSON arguments across deltas and each delta across HTTP writes.
// The complete call is visible before response.completed arrives.
func streamWrite(w http.ResponseWriter) string {
	fmt.Fprint(w, ": keepalive\r\n\r\n")
	fmt.Fprintf(w, "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":%s}\n\n", reasoning)
	fmt.Fprintf(w, `data: {"type":"response.output_item.added","output_index":1,"item":{"id":"fc_1","type":"function_call","status":"in_progress","name":"write","call_id":%q,"arguments":""}}`+"\n\n", callID)

	args := fmt.Sprintf(`{"path":%q,"content":%q}`, outputPath, expected)
	flush := http.NewResponseController(w).Flush
	for _, part := range []string{args[:len(args)/2], args[len(args)/2:]} {
		io.WriteString(w, `data: {"type":"response.function_call_argu`)
		flush()
		fmt.Fprintf(w, `ments.delta","output_index":1,"item_id":"fc_1","delta":%q}`+"\n\n", part)
		flush()
	}
	fmt.Fprintf(w, `data: {"type":"response.function_call_arguments.done","output_index":1,"item_id":"fc_1","arguments":%q}`+"\n\n", args)
	call := fmt.Sprintf(`{"id":"fc_1","type":"function_call","status":"completed","name":"write","call_id":%q,"arguments":%q}`, callID, args)
	fmt.Fprintf(w, `data: {"type":"response.output_item.done","output_index":1,"item":%s}`+"\n\n", call)
	flush()
	return call
}

func complete(w io.Writer, items string) {
	fmt.Fprintf(w, "event: response.completed\ndata: {\"type\":\"response.completed\",\n"+
		"data: \"response\":{\"status\":\"completed\",\"output\":[%s]}}\n\n", items)
}
