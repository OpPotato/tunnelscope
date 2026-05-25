package scheduler

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

type mockProbe struct {
	name   types.ProbeType
	result *types.Evidence
	err    error
	delay  time.Duration
}

func (m *mockProbe) Name() types.ProbeType {
	return m.name
}

func (m *mockProbe) Run(ctx context.Context) types.ProbeResult {
	if m.delay > 0 {
		select {
		case <-time.After(m.delay):
		case <-ctx.Done():
			return types.ProbeResult{ProbeType: m.name, Status: types.ResultFailed, Error: ctx.Err().Error()}
		}
	}

	if m.err != nil {
		return types.ProbeResult{ProbeType: m.name, Status: types.ResultFailed, Error: m.err.Error()}
	}

	result := types.ProbeResult{ProbeType: m.name, Status: types.ResultCompleted}
	if m.result != nil {
		result.Evidence = []types.Evidence{*m.result}
	}
	return result
}

func TestSchedulerRunsProbesAndCollectsEvents(t *testing.T) {
	var events []types.ScanEvent
	var mu sync.Mutex

	handler := func(event types.ScanEvent) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, event)
	}

	scheduler := NewScheduler(handler)
	scheduler.RegisterProbe(&mockProbe{
		name: "ip",
		result: &types.Evidence{
			ID:        "ip-evidence-1",
			ProbeType: types.ProbeIP,
			Timestamp: time.Now(),
			Data:      map[string]interface{}{"ip": "1.2.3.4"},
		},
	})
	scheduler.RegisterProbe(&mockProbe{
		name: "dns",
		result: &types.Evidence{
			ID:        "dns-evidence-1",
			ProbeType: types.ProbeDNS,
			Timestamp: time.Now(),
			Data:      map[string]interface{}{"resolvers": []string{"8.8.8.8"}},
		},
	})

	ctx := context.Background()
	config := types.ScanConfig{}

	if err := scheduler.Run(ctx, config); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	if len(events) == 0 {
		t.Fatal("expected events, got none")
	}

	startedCount := 0
	completedCount := 0
	for _, ev := range events {
		if ev.Status == types.StatusStarted {
			startedCount++
		}
		if ev.Status == types.StatusCompleted {
			completedCount++
		}
	}

	if startedCount != 2 {
		t.Errorf("expected 2 started events, got %d", startedCount)
	}
	if completedCount != 2 {
		t.Errorf("expected 2 completed events, got %d", completedCount)
	}
}

func TestSchedulerHandlesFailure(t *testing.T) {
	var events []types.ScanEvent
	var mu sync.Mutex

	handler := func(event types.ScanEvent) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, event)
	}

	scheduler := NewScheduler(handler)
	scheduler.RegisterProbe(&mockProbe{
		name: "ip",
		result: &types.Evidence{
			ID:        "ip-evidence-1",
			ProbeType: types.ProbeIP,
			Timestamp: time.Now(),
			Data:      map[string]interface{}{"ip": "1.2.3.4"},
		},
	})
	scheduler.RegisterProbe(&mockProbe{
		name: "dns",
		err:  errors.New("dns resolution failed"),
	})

	ctx := context.Background()
	config := types.ScanConfig{}

	if err := scheduler.Run(ctx, config); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	failedCount := 0
	for _, ev := range events {
		if ev.Status == types.StatusFailed {
			failedCount++
			if ev.Error != "dns resolution failed" {
				t.Errorf("expected error 'dns resolution failed', got %s", ev.Error)
			}
		}
	}

	if failedCount != 1 {
		t.Errorf("expected 1 failed event, got %d", failedCount)
	}
}

func TestSchedulerAlreadyRunning(t *testing.T) {
	handler := func(event types.ScanEvent) {}

	scheduler := NewScheduler(handler)
	scheduler.RegisterProbe(&mockProbe{
		name:  "slow",
		delay: 2 * time.Second,
	})

	ctx := context.Background()
	config := types.ScanConfig{}

	go scheduler.Run(ctx, config)
	time.Sleep(100 * time.Millisecond)

	err := scheduler.Run(ctx, config)
	if err == nil {
		t.Fatal("expected error for already running scheduler, got nil")
	}
	if err.Error() != "scheduler already running" {
		t.Errorf("expected 'scheduler already running', got %v", err)
	}
}

type fakeResultProbe struct {
	name   types.ProbeType
	result types.ProbeResult
	delay  time.Duration
}

func (p fakeResultProbe) Name() types.ProbeType { return p.name }

func (p fakeResultProbe) Run(ctx context.Context) types.ProbeResult {
	if p.delay > 0 {
		select {
		case <-time.After(p.delay):
		case <-ctx.Done():
			return types.ProbeResult{ProbeType: p.name, Status: types.ResultFailed, Error: ctx.Err().Error()}
		}
	}
	p.result.ProbeType = p.name
	if p.result.Status == "" {
		p.result.Status = types.ResultCompleted
	}
	return p.result
}

func TestSchedulerProgressUsesSelectedProbeCount(t *testing.T) {
	var events []types.ScanEvent
	sched := NewScheduler(func(ev types.ScanEvent) { events = append(events, ev) })
	sched.RegisterProbe(fakeResultProbe{name: types.ProbeDNS})
	sched.RegisterProbe(fakeResultProbe{name: types.ProbeIP})

	err := sched.Run(context.Background(), types.ScanConfig{Probes: []types.ProbeType{types.ProbeDNS}})
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	var completed []types.ScanEvent
	for _, ev := range events {
		if ev.EventType == types.EventProbeCompleted {
			completed = append(completed, ev)
		}
	}
	if len(completed) != 1 {
		t.Fatalf("completed events = %d, want 1", len(completed))
	}
	if completed[0].Progress != 1.0 {
		t.Fatalf("final progress = %f, want 1.0", completed[0].Progress)
	}
}

func TestSchedulerEmitsDegradedEvent(t *testing.T) {
	var sawDegraded bool
	sched := NewScheduler(func(ev types.ScanEvent) {
		if ev.EventType == types.EventProbeDegraded {
			sawDegraded = true
		}
	})
	sched.RegisterProbe(fakeResultProbe{
		name: types.ProbeDNS,
		result: types.ProbeResult{
			Status:   types.ResultDegraded,
			Warnings: []string{"external provider unavailable"},
		},
	})

	if err := sched.Run(context.Background(), types.ScanConfig{}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !sawDegraded {
		t.Fatal("expected degraded event")
	}
}

func TestSchedulerHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var sawFailed bool
	sched := NewScheduler(func(ev types.ScanEvent) {
		if ev.EventType == types.EventProbeFailed && ev.Error != "" {
			sawFailed = true
		}
	})
	sched.RegisterProbe(fakeResultProbe{name: types.ProbeDNS, delay: time.Second})

	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	_ = sched.Run(ctx, types.ScanConfig{ProbeTimeout: time.Second})
	if !sawFailed {
		t.Fatal("expected failed event after cancellation")
	}
}

func TestSchedulerSerializesHandlerCalls(t *testing.T) {
	const probeCount = 25
	var inHandler atomic.Bool
	var sawConcurrent atomic.Bool

	sched := NewScheduler(func(ev types.ScanEvent) {
		if !inHandler.CompareAndSwap(false, true) {
			sawConcurrent.Store(true)
			return
		}
		time.Sleep(time.Millisecond)
		inHandler.Store(false)
	})
	for i := 0; i < probeCount; i++ {
		sched.RegisterProbe(fakeResultProbe{name: types.ProbeDNS})
	}

	if err := sched.Run(context.Background(), types.ScanConfig{}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if sawConcurrent.Load() {
		t.Fatal("handler was called concurrently")
	}
}
