package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestServerHealthEndpoint(t *testing.T) {
	srv, _, err := NewServer("../../static")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	addr, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer srv.Stop(context.Background())
	if !strings.HasPrefix(addr, "http://") {
		t.Fatalf("addr = %q, want http URL", addr)
	}

	resp, err := http.Get(addr + "/api/health")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected status 200, got %d", resp.StatusCode)
	}

	body, _ := io.ReadAll(resp.Body)
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	if result["healthy"] != true {
		t.Errorf("expected healthy=true, got %v", result["healthy"])
	}
}

func TestServerCollectEndpoint(t *testing.T) {
	srv, evidenceCh, err := NewServer("../../static")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	addr, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer srv.Stop(context.Background())
	if !strings.HasPrefix(addr, "http://") {
		t.Fatalf("addr = %q, want http URL", addr)
	}

	payload := map[string]interface{}{
		"userAgent": "Mozilla/5.0",
		"language":  "en-US",
		"screen": map[string]interface{}{
			"width":  1920,
			"height": 1080,
		},
	}

	body, _ := json.Marshal(payload)
	resp, err := http.Post(addr+"/api/collect", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected status 200, got %d", resp.StatusCode)
	}

	select {
	case ev := <-evidenceCh:
		if ev.Data["userAgent"] != "Mozilla/5.0" {
			t.Errorf("expected userAgent, got %v", ev.Data["userAgent"])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for evidence")
	}
}
