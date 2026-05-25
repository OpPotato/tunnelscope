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
	if events[0].Status != types.StatusStarted {
		t.Fatalf("first status = %q, want %q", events[0].Status, types.StatusStarted)
	}
	last := events[len(events)-1]
	if last.EventType != types.EventScanCompleted {
		t.Fatalf("last event = %q, want %q", last.EventType, types.EventScanCompleted)
	}
	if last.Status != types.StatusCompleted {
		t.Fatalf("last status = %q, want %q", last.Status, types.StatusCompleted)
	}
}

type runnerBlockingProbe struct {
	name  types.ProbeType
	delay time.Duration
}

func (p runnerBlockingProbe) Name() types.ProbeType { return p.name }
func (p runnerBlockingProbe) Run(ctx context.Context) types.ProbeResult {
	select {
	case <-time.After(p.delay):
		return types.ProbeResult{ProbeType: p.name, Status: types.ResultCompleted}
	case <-ctx.Done():
		return types.ProbeResult{ProbeType: p.name, Status: types.ResultFailed, Error: ctx.Err().Error()}
	}
}

func TestRunnerAppliesTotalTimeoutAndEmitsCancelled(t *testing.T) {
	runner := NewRunner(WithProbeFactory(func(config types.ScanConfig, emit func(types.ScanEvent)) []Probe {
		return []Probe{runnerBlockingProbe{name: types.ProbeDNS, delay: 100 * time.Millisecond}}
	}))

	var events []types.ScanEvent
	report, err := runner.Run(context.Background(), types.ScanConfig{TotalTimeout: 10 * time.Millisecond}, func(ev types.ScanEvent) {
		events = append(events, ev)
	})
	if err != context.DeadlineExceeded {
		t.Fatalf("err = %v, want %v", err, context.DeadlineExceeded)
	}
	if report != nil {
		t.Fatalf("report = %#v, want nil", report)
	}

	var sawCancelled bool
	for _, ev := range events {
		if ev.EventType == types.EventScanCompleted {
			t.Fatal("did not expect scan completed event after total timeout")
		}
		if ev.EventType == types.EventScanCancelled {
			sawCancelled = true
			if ev.Status != types.StatusFailed {
				t.Fatalf("cancelled status = %q, want %q", ev.Status, types.StatusFailed)
			}
			if ev.Error == "" {
				t.Fatal("expected cancellation error")
			}
		}
	}
	if !sawCancelled {
		t.Fatal("expected scan cancelled event")
	}
}

func TestRunnerHonorsCallerCancellation(t *testing.T) {
	runner := NewRunner(WithProbeFactory(func(config types.ScanConfig, emit func(types.ScanEvent)) []Probe {
		return []Probe{runnerBlockingProbe{name: types.ProbeDNS, delay: 100 * time.Millisecond}}
	}))

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()

	var events []types.ScanEvent
	report, err := runner.Run(ctx, types.ScanConfig{}, func(ev types.ScanEvent) {
		events = append(events, ev)
	})
	if err != context.Canceled {
		t.Fatalf("err = %v, want %v", err, context.Canceled)
	}
	if report != nil {
		t.Fatalf("report = %#v, want nil", report)
	}

	if events[0].Status != types.StatusStarted {
		t.Fatalf("scan started status = %q, want %q", events[0].Status, types.StatusStarted)
	}
	for _, ev := range events {
		if ev.EventType == types.EventScanCompleted {
			t.Fatal("did not expect scan completed event after cancellation")
		}
	}
	last := events[len(events)-1]
	if last.EventType != types.EventScanCancelled {
		t.Fatalf("last event = %q, want %q", last.EventType, types.EventScanCancelled)
	}
	if last.Status != types.StatusFailed {
		t.Fatalf("cancelled status = %q, want %q", last.Status, types.StatusFailed)
	}
}
