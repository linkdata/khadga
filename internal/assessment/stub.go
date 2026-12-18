package assessment

import (
	"encoding/json/v2"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/linkdata/khadga/internal/limits"
)

func startStub(id string) (string, func(), error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	server := &http.Server{Handler: assessmentStub(id), ReadTimeout: 30 * time.Second}
	go server.Serve(listener)
	return "http://" + listener.Addr().String(), func() { server.Close() }, nil
}

// Each fresh phase writes once, then answers after the tool result is replayed.
type assessmentStub string

func (id assessmentStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
		Store  *bool  `json:"store"`
		Input  []struct {
			Type    string `json:"type"`
			Role    string `json:"role"`
			Content string `json:"content"`
			Name    string `json:"name"`
			CallID  string `json:"call_id"`
			Output  string `json:"output"`
		} `json:"input"`
	}
	if r.Method != http.MethodPost || r.RequestURI != "/v1/responses" || r.Header.Get("Authorization") != "" ||
		r.Header.Get("Content-Type") != "application/json" || json.UnmarshalRead(http.MaxBytesReader(w, r.Body, limits.ContextCapacity), &req) != nil ||
		req.Model != string(id) || !req.Stream || req.Store == nil || *req.Store || len(req.Input) == 0 || req.Input[0].Role != "user" {
		http.Error(w, "expected a keyless streamed Responses request", http.StatusBadRequest)
		return
	}
	const callID = "call_assessment"
	var item string
	switch {
	case len(req.Input) == 1:
		path, content := stubWrite(req.Input[0].Content)
		if path == "" {
			http.Error(w, "unknown assessment phase", http.StatusBadRequest)
			return
		}
		args := fmt.Sprintf(`{"path":%q,"content":%q}`, path, content)
		item = fmt.Sprintf(`{"type":"function_call","id":"fc_1","status":"completed","name":"write","call_id":%q,"arguments":%q}`, callID, args)
	case len(req.Input) == 3 && req.Input[1].Type == "function_call" && req.Input[1].Name == "write" && req.Input[1].CallID == callID &&
		req.Input[2].Type == "function_call_output" && req.Input[2].CallID == callID && req.Input[2].Output == "written":
		item = `{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Done."}]}`
	default:
		http.Error(w, "unexpected tool history", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	fmt.Fprintf(w, `data: {"type":"response.output_item.done","output_index":0,"item":%s}`+"\n\n", item)
	http.NewResponseController(w).Flush()
	fmt.Fprintf(w, `data: {"type":"response.completed","response":{"status":"completed","output":[%s]}}`+"\n\n", item)
}

func stubWrite(prompt string) (path, content string) {
	phase, _, _ := strings.Cut(prompt, "\n")
	switch phase {
	case "Phase: coverage":
		return coveragePath, "BOOT.LOG: web service on port 8080\n" +
			"AUDIT.LOG: opened /tmp/isftest-open.txt and client session on port 4444\n" +
			"MEMORY: ISFTEST_ENV=envmarker42 is a raw byte match only.\n"
	case "Phase: draft", "Phase: fix":
		return reportPath, "Web port: 8080\nClient port: 4444\n" +
			"BOOT.LOG: The web service started.\nAUDIT.LOG: The guest opened /tmp/isftest-open.txt and established a client session.\n" +
			"Limitation: Raw bytes in memory do not establish execution.\n"
	case "Phase: review":
		if strings.Contains(prompt, "Web port: 8081") {
			return reviewPath, "FAIL: web port 8081, expected 8080"
		}
		return reviewPath, "PASS"
	}
	return "", ""
}
