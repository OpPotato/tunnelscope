package scan

import (
	"context"
	"reflect"
	"strings"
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

func TestRunnerRawJSONIncludesFinalProbeResults(t *testing.T) {
	runner := NewRunner(WithProbeFactory(func(config types.ScanConfig, emit func(types.ScanEvent)) []Probe {
		return []Probe{runnerFakeProbe{name: types.ProbeDNS}}
	}))

	report, err := runner.Run(context.Background(), types.ScanConfig{}, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, want := range []string{"probe_results", "observed_signals", "ev-dns"} {
		if !strings.Contains(report.RawJSON, want) {
			t.Fatalf("raw JSON missing %q: %s", want, report.RawJSON)
		}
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

func TestDefaultProbeFactoryDisablesExternalDNSAndIPProviders(t *testing.T) {
	probes := defaultProbeFactory(context.Background(), types.ScanConfig{
		ExternalProvidersEnabled:    false,
		ExternalProvidersConfigured: true,
		LocalFallbackEnabled:        true,
		LocalFallbackConfigured:     true,
	}, nil)

	var sawDNS bool
	var sawIP bool
	for _, probe := range probes {
		switch probe.Name() {
		case types.ProbeDNS:
			sawDNS = true
			providers := probeProviderTypeNames(t, probe, "providers")
			if len(providers) != 1 {
				t.Fatalf("dns provider count = %d (%v), want local provider only", len(providers), providers)
			}
			if !strings.Contains(providers[0], "LocalProvider") {
				t.Fatalf("dns providers = %v, want local provider only", providers)
			}
			if strings.Contains(strings.Join(providers, ","), "IPAPIProvider") {
				t.Fatalf("dns providers = %v, must not include IPAPIProvider", providers)
			}
		case types.ProbeIP:
			sawIP = true
			if enabled := probeBoolField(t, probe, "externalProvidersEnabled"); enabled {
				t.Fatal("ip probe externalProvidersEnabled = true, want false")
			}
		}
	}
	if !sawDNS {
		t.Fatal("expected default factory to include DNS probe")
	}
	if !sawIP {
		t.Fatal("expected default factory to include IP probe")
	}
}

func TestDefaultProbeFactoryEnablesExternalProvidersByDefault(t *testing.T) {
	probes := defaultProbeFactory(context.Background(), types.ScanConfig{}, nil)

	var sawDNS bool
	var sawIP bool
	for _, probe := range probes {
		switch probe.Name() {
		case types.ProbeDNS:
			sawDNS = true
			if configured := probeBoolField(t, probe, "providersConfigured"); configured {
				t.Fatal("dns providersConfigured = true, want default providers")
			}
		case types.ProbeIP:
			sawIP = true
			if enabled := probeBoolField(t, probe, "externalProvidersEnabled"); !enabled {
				t.Fatal("ip probe externalProvidersEnabled = false, want default true")
			}
		}
	}
	if !sawDNS {
		t.Fatal("expected default factory to include DNS probe")
	}
	if !sawIP {
		t.Fatal("expected default factory to include IP probe")
	}
}

func TestDefaultDNSProbeWithoutExternalOrFallbackSkips(t *testing.T) {
	probes := defaultProbeFactory(context.Background(), types.ScanConfig{
		ExternalProvidersEnabled:    false,
		ExternalProvidersConfigured: true,
		LocalFallbackEnabled:        false,
		LocalFallbackConfigured:     true,
	}, nil)

	var sawDNS bool
	var sawIP bool
	for _, probe := range probes {
		switch probe.Name() {
		case types.ProbeDNS:
			sawDNS = true
			result := probe.Run(context.Background())
			if result.Status != types.ResultSkipped {
				t.Fatalf("dns status = %q, want %q", result.Status, types.ResultSkipped)
			}
			if result.Error != "" {
				t.Fatalf("dns error = %q, want empty skipped result error", result.Error)
			}
			if len(result.Warnings) == 0 || !strings.Contains(result.Warnings[0], "DNS providers disabled") {
				t.Fatalf("dns warnings = %v, want disabled providers warning", result.Warnings)
			}
		case types.ProbeIP:
			sawIP = true
			if enabled := probeBoolField(t, probe, "externalProvidersEnabled"); enabled {
				t.Fatal("ip probe externalProvidersEnabled = true, want false")
			}
			result := probe.Run(context.Background())
			if result.Status != types.ResultSkipped {
				t.Fatalf("ip status = %q, want %q", result.Status, types.ResultSkipped)
			}
		}
	}
	if !sawDNS {
		t.Fatal("expected default factory to include DNS probe")
	}
	if !sawIP {
		t.Fatal("expected default factory to include IP probe")
	}
}

func probeProviderTypeNames(t *testing.T, probe Probe, fieldName string) []string {
	t.Helper()
	field := reflect.ValueOf(probe).Elem().FieldByName(fieldName)
	if !field.IsValid() {
		t.Fatalf("probe %T has no field %q", probe, fieldName)
	}

	providers := make([]string, 0, field.Len())
	for i := 0; i < field.Len(); i++ {
		value := field.Index(i)
		if value.Kind() == reflect.Interface && !value.IsNil() {
			value = value.Elem()
		}
		providers = append(providers, value.Type().String())
	}
	return providers
}

func probeBoolField(t *testing.T, probe Probe, fieldName string) bool {
	t.Helper()
	field := reflect.ValueOf(probe).Elem().FieldByName(fieldName)
	if !field.IsValid() {
		t.Fatalf("probe %T has no field %q", probe, fieldName)
	}
	if field.Kind() != reflect.Bool {
		t.Fatalf("probe %T field %q kind = %s, want bool", probe, fieldName, field.Kind())
	}
	return field.Bool()
}

func TestDefaultBrowserProbeSetupUsesProbeTimeout(t *testing.T) {
	originalSetup := browserProbeSetup
	defer func() { browserProbeSetup = originalSetup }()

	deadlineCh := make(chan time.Time, 1)
	deadlineOKCh := make(chan bool, 1)
	browserProbeSetup = func(ctx context.Context, config types.ScanConfig) (Probe, error) {
		deadline, ok := ctx.Deadline()
		deadlineOKCh <- ok
		if ok {
			deadlineCh <- deadline
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}

	started := time.Now()
	probe := newDefaultBrowserProbe(context.Background(), types.ScanConfig{ProbeTimeout: 20 * time.Millisecond})
	elapsed := time.Since(started)
	if elapsed > 200*time.Millisecond {
		t.Fatalf("browser setup took %s, want bounded by probe timeout", elapsed)
	}

	if deadlineOK := <-deadlineOKCh; !deadlineOK {
		t.Fatal("expected setup context deadline")
	}
	deadline := <-deadlineCh
	if timeout := deadline.Sub(started); timeout <= 0 || timeout > 50*time.Millisecond {
		t.Fatalf("setup timeout = %s, want derived from probe timeout", timeout)
	}

	result := probe.Run(context.Background())
	if result.Status != types.ResultFailed {
		t.Fatalf("status = %q, want failed", result.Status)
	}
	if !strings.Contains(result.Error, context.DeadlineExceeded.Error()) {
		t.Fatalf("error = %q, want deadline exceeded", result.Error)
	}
}

func TestCleanupProbesUsesBoundedContext(t *testing.T) {
	probe := cleanupRecordingProbe{
		deadlineSet: make(chan bool, 1),
		timeout:     make(chan time.Duration, 1),
	}

	cleanupProbes([]Probe{probe})

	if deadlineSet := <-probe.deadlineSet; !deadlineSet {
		t.Fatal("cleanup context has no deadline")
	}
	timeout := <-probe.timeout
	if timeout <= 0 || timeout > 6*time.Second {
		t.Fatalf("cleanup timeout = %s, want bounded cleanup timeout", timeout)
	}
}

type cleanupRecordingProbe struct {
	deadlineSet chan bool
	timeout     chan time.Duration
}

func (p cleanupRecordingProbe) Name() types.ProbeType { return types.ProbeBrowser }
func (p cleanupRecordingProbe) Run(ctx context.Context) types.ProbeResult {
	return types.ProbeResult{ProbeType: types.ProbeBrowser, Status: types.ResultCompleted}
}
func (p cleanupRecordingProbe) Cleanup(ctx context.Context) {
	deadline, ok := ctx.Deadline()
	p.deadlineSet <- ok
	if ok {
		p.timeout <- time.Until(deadline)
		return
	}
	p.timeout <- 0
}
