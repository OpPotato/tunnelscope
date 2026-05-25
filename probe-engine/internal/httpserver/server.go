package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

type Server struct {
	mu       sync.Mutex
	listener net.Listener
	server   *http.Server
	mux      *http.ServeMux
	evidence chan types.Evidence
}

func NewServer(staticDir string) (*Server, chan types.Evidence, error) {
	evidenceCh := make(chan types.Evidence, 100)

	mux := http.NewServeMux()
	s := &Server{
		mux:      mux,
		evidence: evidenceCh,
	}

	// API routes
	mux.HandleFunc("/api/collect", s.handleCollect)
	mux.HandleFunc("/api/health", s.handleHealth)

	// Static files
	fs := http.FileServer(http.Dir(staticDir))
	mux.Handle("/", fs)

	return s, evidenceCh, nil
}

func (s *Server) Start(addr string) (string, error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return "", fmt.Errorf("failed to listen: %w", err)
	}
	s.listener = listener
	s.server = &http.Server{
		Addr:    listener.Addr().String(),
		Handler: s.mux,
	}

	go func() {
		if err := s.server.Serve(listener); err != nil && err != http.ErrServerClosed {
			fmt.Printf("http server error: %v\n", err)
		}
	}()

	return "http://" + listener.Addr().String(), nil
}

func (s *Server) Stop(ctx context.Context) error {
	if s.server != nil {
		return s.server.Shutdown(ctx)
	}
	return nil
}

func (s *Server) Addr() string {
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return ""
}

func (s *Server) handleCollect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}

	var data map[string]interface{}
	if err := json.Unmarshal(body, &data); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	evidence := types.Evidence{
		ID:        fmt.Sprintf("collect-%d", time.Now().UnixNano()),
		ProbeType: types.ProbeBrowser,
		Timestamp: time.Now(),
		Data:      data,
	}

	select {
	case s.evidence <- evidence:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"ok": true})
	default:
		http.Error(w, "Evidence buffer full", http.StatusServiceUnavailable)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"healthy": true})
}
