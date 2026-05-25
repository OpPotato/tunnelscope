package scan

import (
	"context"
	"testing"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

type runnerFakeProbe struct{ name types.ProbeType }

func (p runnerFakeProbe) Name() types.ProbeType { return p.name }
func (p runnerFakeProbe) Run(ctx context.Context) types.ProbeResult {
	return types.ProbeResult{
		ProbeType:   p.name,
		Status:      types.ResultCompleted,
		StartedAt:   time.Now().UTC(),
		CompletedAt: time.Now().UTC(),
		Evidence: []types.Evidence{{
			ID:               "ev-" + string(p.name),
			ProbeType:        p.name,
			Source:           types.SourceSystem,
			ObservationLevel: types.ObservationNetworkSignal,
			Subject:          types.SubjectRoute,
			Summary:          "fake evidence",
			Timestamp:        time.Now().UTC(),
		}},
	}
}

func TestRunnerEmitsStartedAndCompletedReport(t *testing.T) {
	runner := NewRunner(WithProbeFactory(func(config types.ScanConfig, emit func(types.ScanEvent)) []Probe {
		return []Probe{runnerFakeProbe{name: types.ProbeRoute}}
	}))

	var events []types.ScanEvent
	report, err := runner.Run(context.Background(), types.ScanConfig{}, func(ev types.ScanEvent) {
		events = append(events, ev)
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if report == nil {
		t.Fatal("expected report")
	}
	if len(report.Evidence) != 1 {
		t.Fatalf("report evidence = %d, want 1", len(report.Evidence))
	}
	if events[0].EventType != types.EventScanStarted {
		t.Fatalf("first event = %q, want %q", events[0].EventType, types.EventScanStarted)
	}
	if events[len(events)-1].EventType != types.EventScanCompleted {
		t.Fatalf("last event = %q, want %q", events[len(events)-1].EventType, types.EventScanCompleted)
	}
}
