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
		"webgl": map[string]interface{}{
			"vendor":   "Google Inc.",
			"renderer": "ANGLE Metal Renderer",
		},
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
	if ev.ObservationLevel != types.ObservationBrowserSignal {
		t.Fatalf("observation = %q, want %q", ev.ObservationLevel, types.ObservationBrowserSignal)
	}
	if ev.Subject != types.SubjectBrowserFingerprint {
		t.Fatalf("subject = %q", ev.Subject)
	}
	assertStringField(t, ev.Data, "userAgent")
	assertStringField(t, ev.Data, "language")
	assertStringField(t, ev.Data, "timezone")
	assertStringField(t, ev.Data, "platform")
	assertNonEmptySliceField(t, ev.Data, "languages")
	assertNonNilField(t, ev.Data, "screen")
	assertNonNilField(t, ev.Data, "webgl")
	if _, ok := ev.Data["webrtc"]; ok {
		t.Fatalf("browser evidence unexpectedly includes webrtc data: %#v", ev.Data["webrtc"])
	}
}

func assertStringField(t *testing.T, data map[string]interface{}, field string) {
	t.Helper()
	value, ok := data[field].(string)
	if !ok || value == "" {
		t.Fatalf("expected non-empty string field %q, got %#v", field, data[field])
	}
}

func assertNonEmptySliceField(t *testing.T, data map[string]interface{}, field string) {
	t.Helper()
	value, ok := data[field].([]interface{})
	if !ok || len(value) == 0 {
		t.Fatalf("expected non-empty slice field %q, got %#v", field, data[field])
	}
}

func assertNonNilField(t *testing.T, data map[string]interface{}, field string) {
	t.Helper()
	if data[field] == nil {
		t.Fatalf("expected non-nil field %q", field)
	}
}
