package scheduler

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

const defaultProbeTimeout = 30 * time.Second

type Scheduler struct {
	probes  []Probe
	handler ResultHandler
	mu      sync.Mutex
	running bool
}

func NewScheduler(handler ResultHandler) *Scheduler {
	return &Scheduler{handler: handler}
}

func (s *Scheduler) RegisterProbe(p Probe) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.probes = append(s.probes, p)
}

func (s *Scheduler) Run(ctx context.Context, config types.ScanConfig) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return fmt.Errorf("scheduler already running")
	}
	s.running = true
	registered := append([]Probe(nil), s.probes...)
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()

	events := make(chan types.ScanEvent, len(registered)*2+1)
	dispatchDone := make(chan struct{})
	go func() {
		defer close(dispatchDone)
		for ev := range events {
			if s.handler != nil {
				s.handler(ev)
			}
		}
	}()
	emit := func(ev types.ScanEvent) { events <- ev }
	defer func() {
		close(events)
		<-dispatchDone
	}()

	selected := make([]Probe, 0, len(registered))
	for _, probe := range registered {
		if isProbeSelected(probe.Name(), config.Probes) {
			selected = append(selected, probe)
			continue
		}
		emit(types.ScanEvent{
			EventType: types.EventProbeSkipped,
			ProbeID:   probeEventID(probe.Name()),
			Type:      probe.Name(),
			Progress:  0,
		})
	}

	if len(selected) == 0 {
		return nil
	}

	probeTimeout := config.ProbeTimeout
	if probeTimeout == 0 {
		probeTimeout = defaultProbeTimeout
	}

	var wg sync.WaitGroup
	completed := 0
	var completedMu sync.Mutex

	for _, probe := range selected {
		wg.Add(1)
		go func(p Probe) {
			defer wg.Done()

			completedMu.Lock()
			progress := float64(completed) / float64(len(selected))
			completedMu.Unlock()

			if err := ctx.Err(); err != nil {
				emitFailure(emit, p.Name(), err, progress)
				return
			}

			emit(types.ScanEvent{
				EventType: types.EventProbeStarted,
				ProbeID:   probeEventID(p.Name()),
				Type:      p.Name(),
				Status:    types.StatusStarted,
				Progress:  progress,
			})

			probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()

			result := p.Run(probeCtx)
			result.ProbeType = p.Name()

			if err := probeCtx.Err(); err != nil && result.Status != types.ResultFailed {
				result.Status = types.ResultFailed
				result.Error = err.Error()
			}
			if result.Status == "" {
				result.Status = types.ResultCompleted
			}

			completedMu.Lock()
			completed++
			progress = float64(completed) / float64(len(selected))
			completedMu.Unlock()

			emit(resultEvent(p.Name(), result, progress))
		}(probe)
	}

	wg.Wait()
	return nil
}

func emitFailure(emit func(types.ScanEvent), probeType types.ProbeType, err error, progress float64) {
	result := types.ProbeResult{
		ProbeType: probeType,
		Status:    types.ResultFailed,
		Error:     err.Error(),
	}
	emit(resultEvent(probeType, result, progress))
}

func isProbeSelected(probeType types.ProbeType, selected []types.ProbeType) bool {
	if len(selected) == 0 {
		return true
	}
	for _, selectedType := range selected {
		if selectedType == probeType {
			return true
		}
	}
	return false
}

func resultEvent(probeType types.ProbeType, result types.ProbeResult, progress float64) types.ScanEvent {
	probeID := probeEventID(probeType)
	var evidence *types.Evidence
	if len(result.Evidence) > 0 {
		evidence = &result.Evidence[0]
		probeID = evidence.ID
	}

	return types.ScanEvent{
		EventType: eventTypeForResult(result.Status),
		ProbeID:   probeID,
		Type:      probeType,
		Status:    statusForResult(result.Status),
		Evidence:  evidence,
		Result:    &result,
		Error:     result.Error,
		Progress:  progress,
	}
}

func eventTypeForResult(status types.ResultStatus) types.ScanEventType {
	switch status {
	case types.ResultCompleted:
		return types.EventProbeCompleted
	case types.ResultDegraded:
		return types.EventProbeDegraded
	case types.ResultSkipped:
		return types.EventProbeSkipped
	case types.ResultFailed:
		return types.EventProbeFailed
	default:
		return types.EventProbeFailed
	}
}

func statusForResult(status types.ResultStatus) types.ProbeStatus {
	switch status {
	case types.ResultCompleted, types.ResultDegraded:
		return types.StatusCompleted
	case types.ResultFailed:
		return types.StatusFailed
	default:
		return ""
	}
}

func probeEventID(probeType types.ProbeType) string {
	return fmt.Sprintf("%s-%d", probeType, time.Now().UnixNano())
}
