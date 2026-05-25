package api

import (
	"context"
	"fmt"
	"sync"

	"github.com/tunnelscope/probe-engine/internal/correlation"
	"github.com/tunnelscope/probe-engine/internal/httpserver"
	"github.com/tunnelscope/probe-engine/internal/probes/browser"
	"github.com/tunnelscope/probe-engine/internal/probes/dns"
	"github.com/tunnelscope/probe-engine/internal/probes/ip"
	"github.com/tunnelscope/probe-engine/internal/probes/quic"
	"github.com/tunnelscope/probe-engine/internal/probes/route"
	"github.com/tunnelscope/probe-engine/internal/probes/webrtc"
	"github.com/tunnelscope/probe-engine/internal/report"
	"github.com/tunnelscope/probe-engine/internal/scheduler"
	"github.com/tunnelscope/probe-engine/pkg/types"
)

// RunStandaloneScan executes a complete scan without requiring gRPC.
// It starts the internal HTTP server, runs all probes, correlates findings,
// and returns the diagnostic report.
func RunStandaloneScan(ctx context.Context, scanConfig types.ScanConfig) (*types.DiagnosticReport, error) {
	// Start HTTP server for browser/WebRTC tests (probes reference its URL)
	hs, _, err := httpserver.NewServer("")
	if err != nil {
		return nil, fmt.Errorf("failed to create http server: %w", err)
	}
	serverURL, err := hs.Start("127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("failed to start http server: %w", err)
	}
	defer hs.Stop(context.Background())

	var evidenceMu sync.Mutex
	var allEvidence []types.Evidence

	handler := func(ev types.ScanEvent) {
		if ev.Status == types.StatusCompleted && ev.Evidence != nil {
			evidenceMu.Lock()
			allEvidence = append(allEvidence, *ev.Evidence)
			evidenceMu.Unlock()
		}
	}

	// Create scheduler and register probes
	sched := scheduler.NewScheduler(handler)
	sched.RegisterProbe(dns.NewProbe())
	sched.RegisterProbe(ip.NewProbe())
	sched.RegisterProbe(route.NewProbe())
	sched.RegisterProbe(quic.NewProbe())
	sched.RegisterProbe(webrtc.NewProbe(serverURL))
	sched.RegisterProbe(browser.NewProbe(serverURL))

	// Run
	if err := sched.Run(ctx, scanConfig); err != nil {
		return nil, err
	}

	// Correlate
	engine := correlation.NewEngine(nil)
	findings := engine.Correlate(allEvidence)

	// Build report
	diagReport := report.BuildReport(scanConfig, allEvidence, findings)
	return diagReport, nil
}
