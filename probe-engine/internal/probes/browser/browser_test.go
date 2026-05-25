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

type fakeSignalCollector struct{}

func (fakeSignalCollector) CollectSignals(ctx context.Context, url string) (map[string]interface{}, error) {
	return map[string]interface{}{
		"userAgent": "Mozilla/5.0 Test Chrome",
		"language":  "en-GB",
		"languages": []interface{}{"en-GB", "en"},
		"timezone":  "Europe/London",
		"platform":  "MacIntel",
		"screen":    map[string]interface{}{"width": 1440, "height": 900},
	}, nil
}

func TestProbeRunCollectsChromeSignals(t *testing.T) {
	p := NewProbe("http://127.0.0.1:9000/test.html", WithSignalCollector(fakeSignalCollector{}))
	result := p.Run(context.Background())
	if result.Status != types.ResultCompleted {
		t.Fatalf("status = %q error=%q", result.Status, result.Error)
	}
	if len(result.Evidence) != 1 {
		t.Fatalf("evidence = %d, want 1", len(result.Evidence))
	}
	ev := result.Evidence[0]
	if ev.Source != types.SourceChrome {
		t.Fatalf("source = %q, want chrome", ev.Source)
	}
	if ev.Subject != types.SubjectBrowserFingerprint {
		t.Fatalf("subject = %q", ev.Subject)
	}
	if ev.Data["userAgent"] == "" {
		t.Fatal("expected userAgent")
	}
}
