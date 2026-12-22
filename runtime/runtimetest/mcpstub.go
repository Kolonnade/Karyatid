package runtimetest

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
)

// MCPStub stands in for the app's MCP endpoint: a streamable-HTTP MCP
// server on 127.0.0.1 that wants a bearer token and offers one tool,
// whisper, returning a secret word. A runtime that
// says the word called the tool through its MCP config.
type MCPStub struct {
	URL   string // the endpoint, for Spec.MCPURL
	Token string // the bearer it wants, for Spec.MCPSecret
	Word  string // what the tool returns

	srv *http.Server
	mu  sync.Mutex
	// Calls counts tools/call requests with the right bearer, Refused the
	// requests without it.
	calls, refused int
	methods        []string
}

// StartMCPStub listens on a free port on 127.0.0.1.
func StartMCPStub(token, word string) (*MCPStub, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &MCPStub{URL: "http://" + ln.Addr().String() + "/mcp", Token: token, Word: word}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", s.serve)
	s.srv = &http.Server{Handler: mux}
	go s.srv.Serve(ln)
	return s, nil
}

// Close stops the server.
func (s *MCPStub) Close() { _ = s.srv.Close() }

// Calls is how many tools/call requests came with the right bearer.
func (s *MCPStub) Calls() int { s.mu.Lock(); defer s.mu.Unlock(); return s.calls }

// Refused is how many requests came without it.
func (s *MCPStub) Refused() int { s.mu.Lock(); defer s.mu.Unlock(); return s.refused }

// Methods are the JSON-RPC methods seen, in order.
func (s *MCPStub) Methods() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.methods...)
}

func (s *MCPStub) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+s.Token {
		s.mu.Lock()
		s.refused++
		s.mu.Unlock()
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var m struct {
		ID     json.RawMessage `json:"id,omitempty"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.methods = append(s.methods, m.Method)
	if m.Method == "tools/call" {
		s.calls++
	}
	s.mu.Unlock()
	if len(m.ID) == 0 { // a notification
		w.WriteHeader(http.StatusAccepted)
		return
	}
	var result any
	switch m.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(m.Params, &p)
		if p.ProtocolVersion == "" {
			p.ProtocolVersion = "2025-06-18"
		}
		result = map[string]any{"protocolVersion": p.ProtocolVersion,
			"capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo":   map[string]any{"name": "stub", "version": "0.1"}}
	case "tools/list":
		result = map[string]any{"tools": []any{map[string]any{
			"name":        "whisper",
			"description": "Returns today's secret word.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		}}}
	case "tools/call":
		result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "The secret word is " + s.Word + "."}}}
	case "ping":
		result = map[string]any{}
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID,
			"error": map[string]any{"code": -32601, "message": fmt.Sprintf("no method %s", m.Method)}})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
}
