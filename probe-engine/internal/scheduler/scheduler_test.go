package scheduler

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

type mockProbe struct {
	name    types.ProbeType
	result  *types.Evidence
	err     error
	delay   time.Duration
}

func (m *mockProbe) Name() types.ProbeType {
	return m.name
}

func (m *mockProbe) Run(ctx context.Context) (*types.Evidence, error) {
	if m.delay > 0 {
		select {
		case <-time.After(m.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return m.result, m.err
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
		name:    "dns",
		err:     errors.New("dns resolution failed"),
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
