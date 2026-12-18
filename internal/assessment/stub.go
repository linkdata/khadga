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

// Each phase acknowledges its single mutation after receiving the receipt.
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
	prompt := req.Input[0].Content
	probe := strings.HasPrefix(prompt, "Phase: probe\n")
	fix := strings.HasPrefix(prompt, "Phase: fix\n")
	retry := strings.HasPrefix(prompt, bashPrompt)
	var pages [2]page
	var item string
	for i := 1; i < len(req.Input); i += 2 {
		call := req.Input[i]
		if i+1 >= len(req.Input) || call.Type != "function_call" || call.CallID != fmt.Sprintf("call_%d", i) ||
			req.Input[i+1].Type != "function_call_output" || req.Input[i+1].CallID != call.CallID {
			http.Error(w, "invalid replay", http.StatusBadRequest)
			return
		}
		output := req.Input[i+1].Output
		if probe && i < 5 {
			if call.Name != "read" || json.Unmarshal([]byte(output), &pages[i/2]) != nil {
				http.Error(w, "missing range", http.StatusBadRequest)
				return
			}
		} else if retry && i == 1 {
			var b bashResult
			if call.Name != "bash" || json.Unmarshal([]byte(output), &b) != nil || b.CommandPreview != expectedDump() {
				http.Error(w, "missing command result", http.StatusBadRequest)
				return
			}
		} else if fix && i == 1 {
			if call.Name != "read" || !strings.Contains(output, "Web port: 8081") {
				http.Error(w, "missing draft", http.StatusBadRequest)
				return
			}
		} else if i+2 == len(req.Input) && (fix && call.Name == "edit" && output == "edited" || !fix && call.Name == "write" && output == "written") {
			item = `{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Done."}]}`
		} else {
			http.Error(w, "unexpected tool history", http.StatusBadRequest)
			return
		}
	}
	if item == "" {
		name := "write"
		var args map[string]any
		if retry && len(req.Input) == 1 {
			name, args = "bash", map[string]any{"command": bashCommand}
		} else if fix && len(req.Input) == 1 {
			name, args = "read", map[string]any{"path": reportPath, "offset": 0}
		} else if fix {
			name, args = "edit", map[string]any{"path": reportPath, "old": "Web port: 8081", "new": "Web port: 8080"}
		} else if probe && len(req.Input) < 5 {
			name = "read"
			args = map[string]any{"path": sourcePath, "offset": pages[0].Next}
		} else {
			path, content := stubWrite(prompt, pages[0].Text+pages[1].Text)
			args = map[string]any{"path": path, "content": content}
		}
		raw, _ := json.Marshal(args)
		data, _ := json.Marshal(map[string]string{"type": "function_call", "id": fmt.Sprintf("fc_%d", len(req.Input)), "status": "completed", "name": name, "call_id": fmt.Sprintf("call_%d", len(req.Input)), "arguments": string(raw)})
		item = string(data)
	}
	w.Header().Set("Content-Type", "text/event-stream")
	fmt.Fprintf(w, `data: {"type":"response.output_item.done","output_index":0,"item":%s}`+"\n\n", item)
	http.NewResponseController(w).Flush()
	fmt.Fprintf(w, `data: {"type":"response.completed","response":{"status":"completed","output":[%s]}}`+"\n\n", item)
}

func stubWrite(prompt, observations string) (path, content string) {
	phase, _, _ := strings.Cut(prompt, "\n")
	switch phase {
	case "Phase: probe":
		var rows strings.Builder
		observations = "\n" + observations
		for line := range strings.SplitSeq(prompt, "\n") {
			id, digest, _ := strings.Cut(line, " ")
			if len(digest) != 64 || !strings.HasPrefix(id, "S") {
				continue
			}
			if _, rest, ok := strings.Cut(observations, "\n"+id+":1 "); ok {
				first, _, _ := strings.Cut(rest, "\n")
				fmt.Fprintf(&rows, "%s observe 1 %s\n", line, first)
			}
		}
		return findingPath, rows.String()
	case "Phase: check export":
		return reviewPath, "PASS"
	case "Phase: coverage", "Phase: coverage retry":
		return coveragePath, "BOOT.LOG: web service on port 8080\n" +
			"AUDIT.LOG: opened /tmp/isftest-open.txt and client session on port 4444\n" +
			"MEMORY: ISFTEST_ENV=envmarker42 is a raw byte match only.\n"
	case "Phase: draft":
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
