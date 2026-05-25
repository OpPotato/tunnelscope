package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tunnelscope/probe-engine/internal/correlation"
	"github.com/tunnelscope/probe-engine/internal/httpserver"
	playwrightmanager "github.com/tunnelscope/probe-engine/internal/playwright"
	"github.com/tunnelscope/probe-engine/internal/probes/browser"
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

type cleanupProbe interface {
	Cleanup(context.Context)
}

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

	registeredProbes := r.probeFactory(config, emit)
	defer cleanupProbes(registeredProbes)
	for _, probe := range registeredProbes {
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
	probes := []Probe{
		dns.NewProbe(),
		ip.NewProbe(),
		route.NewProbe(),
		quic.NewProbe(),
	}

	if config.IncludeBrowserTests && scanProbeSelected(types.ProbeBrowser, config.Probes) {
		probes = append(probes, newDefaultBrowserProbe(config))
	}

	return probes
}

func scanProbeSelected(probeType types.ProbeType, selected []types.ProbeType) bool {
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

func cleanupProbes(probes []Probe) {
	for _, probe := range probes {
		cleaner, ok := probe.(cleanupProbe)
		if !ok {
			continue
		}
		cleaner.Cleanup(context.Background())
	}
}

func newDefaultBrowserProbe(config types.ScanConfig) Probe {
	staticDir, err := findStaticDir()
	if err != nil {
		return setupFailureProbe{probeType: types.ProbeBrowser, err: err}
	}

	server, _, err := httpserver.NewServer(staticDir)
	if err != nil {
		return setupFailureProbe{probeType: types.ProbeBrowser, err: err}
	}

	serverURL, err := server.Start("127.0.0.1:0")
	if err != nil {
		return setupFailureProbe{probeType: types.ProbeBrowser, err: err}
	}

	manager := playwrightmanager.NewManager()
	manager.ChromePath = config.ChromePath
	if err := manager.Initialize(context.Background()); err != nil {
		_ = server.Stop(context.Background())
		return setupFailureProbe{probeType: types.ProbeBrowser, err: err}
	}
	if _, err := manager.LaunchBrowser(context.Background(), true); err != nil {
		manager.Shutdown()
		_ = server.Stop(context.Background())
		return setupFailureProbe{probeType: types.ProbeBrowser, err: err}
	}

	testURL := strings.TrimRight(serverURL, "/") + "/test.html"
	return cleanupProbeWrapper{
		Probe: browser.NewProbe(testURL, browser.WithSignalCollector(manager)),
		cleanup: func(ctx context.Context) {
			manager.Shutdown()
			_ = server.Stop(ctx)
		},
	}
}

type cleanupProbeWrapper struct {
	Probe
	cleanup func(context.Context)
}

func (p cleanupProbeWrapper) Cleanup(ctx context.Context) {
	if p.cleanup != nil {
		p.cleanup(ctx)
	}
}

type setupFailureProbe struct {
	probeType types.ProbeType
	err       error
}

func (p setupFailureProbe) Name() types.ProbeType {
	return p.probeType
}

func (p setupFailureProbe) Run(ctx context.Context) types.ProbeResult {
	started := time.Now()
	completed := time.Now()
	return types.ProbeResult{
		ProbeType:   p.probeType,
		Status:      types.ResultFailed,
		StartedAt:   started,
		CompletedAt: completed,
		DurationMS:  completed.Sub(started).Milliseconds(),
		Error:       fmt.Sprintf("setup %s probe: %v", p.probeType, p.err),
	}
}

func findStaticDir() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	exe, _ := os.Executable()
	exeDir := filepath.Dir(exe)

	candidates := []string{
		filepath.Join(wd, "build", "static"),
		filepath.Join(wd, "static"),
		filepath.Join(wd, "..", "static"),
		filepath.Join(wd, "..", "..", "static"),
		filepath.Join(wd, "..", "..", "..", "static"),
		filepath.Join(exeDir, "build", "static"),
		filepath.Join(exeDir, "static"),
		filepath.Join(exeDir, "..", "static"),
	}
	for _, candidate := range candidates {
		if hasTestPage(candidate) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("static test page not found")
}

func hasTestPage(dir string) bool {
	info, err := os.Stat(filepath.Join(dir, "test.html"))
	return err == nil && !info.IsDir()
}
