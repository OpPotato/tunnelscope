package scheduler

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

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
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()

	var wg sync.WaitGroup
	probeCount := len(s.probes)
	completed := 0
	var completedMu sync.Mutex

	for _, probe := range s.probes {
		wg.Add(1)
		go func(p Probe) {
			defer wg.Done()

			if len(config.Probes) > 0 {
				found := false
				for _, pt := range config.Probes {
					if pt == p.Name() {
						found = true
						break
					}
				}
				if !found {
					return
				}
			}

			completedMu.Lock()
			progress := float64(completed) / float64(probeCount)
			completedMu.Unlock()

			s.handler(types.ScanEvent{
				ProbeID:  fmt.Sprintf("%s-%d", p.Name(), time.Now().UnixNano()),
				Type:     p.Name(),
				Status:   types.StatusStarted,
				Progress: progress,
			})

			probeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()

			evidence, err := p.Run(probeCtx)

			completedMu.Lock()
			completed++
			progress = float64(completed) / float64(probeCount)
			completedMu.Unlock()

			if err != nil {
				s.handler(types.ScanEvent{
					ProbeID:  fmt.Sprintf("%s-%d", p.Name(), time.Now().UnixNano()),
					Type:     p.Name(),
					Status:   types.StatusFailed,
					Error:    err.Error(),
					Progress: progress,
				})
				return
			}

			s.handler(types.ScanEvent{
				ProbeID:  evidence.ID,
				Type:     p.Name(),
				Status:   types.StatusCompleted,
				Evidence: evidence,
				Progress: progress,
			})
		}(probe)
	}

	wg.Wait()
	return nil
}
