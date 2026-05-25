package webrtc

import (
	"context"
	"testing"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func TestProbeName(t *testing.T) {
	p := NewProbe("http://localhost:8080")
	if p.Name() != types.ProbeWebRTC {
		t.Errorf("expected name %s, got %s", types.ProbeWebRTC, p.Name())
	}
}

func TestProbeRun(t *testing.T) {
	p := NewProbe("http://127.0.0.1:9000/test.html")
	ctx := context.Background()
	evidence, err := p.Run(ctx)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if evidence.ProbeType != types.ProbeWebRTC {
		t.Errorf("expected probe type %s, got %s", types.ProbeWebRTC, evidence.ProbeType)
	}
	if evidence.Data["test_page_url"] != "http://127.0.0.1:9000/test.html" {
		t.Errorf("expected test page URL, got %v", evidence.Data["test_page_url"])
	}
}
