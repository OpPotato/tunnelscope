package browser

import (
	"context"
	"testing"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func TestProbeName(t *testing.T) {
	p := NewProbe("http://localhost:8080")
	if p.Name() != types.ProbeBrowser {
		t.Errorf("expected name %s, got %s", types.ProbeBrowser, p.Name())
	}
}

func TestProbeRun(t *testing.T) {
	p := NewProbe("http://127.0.0.1:9000/test.html")
	ctx := context.Background()
	evidence, err := p.Run(ctx)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if evidence.ProbeType != types.ProbeBrowser {
		t.Errorf("expected probe type %s, got %s", types.ProbeBrowser, evidence.ProbeType)
	}
	if evidence.Data["test_page_url"] != "http://127.0.0.1:9000/test.html" {
		t.Errorf("expected test page URL, got %v", evidence.Data["test_page_url"])
	}
	
	signals, ok := evidence.Data["signals_collected"].([]string)
	if !ok {
		t.Fatal("expected signals_collected to be []string")
	}
	if len(signals) == 0 {
		t.Error("expected non-empty signals list")
	}
}
