package scan

import (
	"context"
	"sync"

	"github.com/tunnelscope/probe-engine/internal/correlation"
	"github.com/tunnelscope/probe-engine/internal/probes/dns"
	"github.com/tunnelscope/probe-engine/internal/probes/ip"
	"github.com/tunnelscope/probe-engine/internal/probes/quic"
	"github.com/tunnelscope/probe-engine/internal/probes/route"
	"github.com/tunnelscope/probe-engine/internal/report"
	"github.com/tunnelscope/probe-engine/internal/scheduler"
	"github.com/tunnelscope/probe-engine/pkg/types"
)

type Probe = scheduler.Probe

type ProbeFactory func(config types.ScanConfig, emit func(types.ScanEvent)) []Probe

type Runner struct {
	probeFactory ProbeFactory
}

type Option func(*Runner)

func NewRunner(opts ...Option) *Runner {
	runner := &Runner{probeFactory: defaultProbeFactory}
	for _, opt := range opts {
		opt(runner)
	}
	return runner
}

func WithProbeFactory(factory ProbeFactory) Option {
	return func(r *Runner) {
		r.probeFactory = factory
	}
}

func (r *Runner) Run(
	ctx context.Context,
	config types.ScanConfig,
	emit func(types.ScanEvent),
) (*types.DiagnosticReport, error) {
	if emit == nil {
		emit = func(types.ScanEvent) {}
	}

	runCtx := ctx
	cancel := func() {}
	if config.TotalTimeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, config.TotalTimeout)
	}
	defer cancel()

	emit(types.ScanEvent{
		EventType: types.EventScanStarted,
		Status:    types.StatusStarted,
		Progress:  0,
	})

	var mu sync.Mutex
	probeResults := make([]types.ProbeResult, 0)
	evidence := make([]types.Evidence, 0)

	sched := scheduler.NewScheduler(func(ev types.ScanEvent) {
		if ev.Result != nil {
			mu.Lock()
			probeResults = append(probeResults, *ev.Result)
			evidence = append(evidence, ev.Result.Evidence...)
			mu.Unlock()
		}
		emit(ev)
	})

	for _, probe := range r.probeFactory(config, emit) {
		sched.RegisterProbe(probe)
	}

	if err := sched.Run(runCtx, config); err != nil {
		return nil, err
	}
	if err := runCtx.Err(); err != nil {
		emit(types.ScanEvent{
			EventType: types.EventScanCancelled,
			Status:    types.StatusFailed,
			Error:     err.Error(),
			Progress:  1,
		})
		return nil, err
	}

	mu.Lock()
	collectedEvidence := append([]types.Evidence(nil), evidence...)
	collectedResults := append([]types.ProbeResult(nil), probeResults...)
	mu.Unlock()

	findings := correlation.NewEngine(nil).Correlate(collectedEvidence)
	report := report.BuildReport(config, collectedEvidence, findings)
	report.ProbeResults = collectedResults
	report.ObservedSignals = collectedEvidence

	emit(types.ScanEvent{
		EventType: types.EventScanCompleted,
		Status:    types.StatusCompleted,
		Report:    report,
		Progress:  1,
	})

	return report, nil
}

func defaultProbeFactory(config types.ScanConfig, emit func(types.ScanEvent)) []Probe {
	return []Probe{
		dns.NewProbe(),
		ip.NewProbe(),
		route.NewProbe(),
		quic.NewProbe(),
	}
}
