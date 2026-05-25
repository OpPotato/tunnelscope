package api

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	pb "github.com/tunnelscope/probe-engine/proto"
	"github.com/tunnelscope/probe-engine/pkg/types"
	"github.com/tunnelscope/probe-engine/internal/scheduler"
	"github.com/tunnelscope/probe-engine/internal/correlation"
	"github.com/tunnelscope/probe-engine/internal/report"
	"github.com/tunnelscope/probe-engine/internal/httpserver"
	"github.com/tunnelscope/probe-engine/internal/probes/dns"
	"github.com/tunnelscope/probe-engine/internal/probes/ip"
	"github.com/tunnelscope/probe-engine/internal/probes/route"
	"github.com/tunnelscope/probe-engine/internal/probes/quic"
	"github.com/tunnelscope/probe-engine/internal/probes/webrtc"
	"github.com/tunnelscope/probe-engine/internal/probes/browser"
)

func (s *Server) Health(ctx context.Context, req *pb.HealthRequest) (*pb.HealthResponse, error) {
	return &pb.HealthResponse{
		Healthy: true,
		Version: version,
	}, nil
}

func (s *Server) StartScan(config *pb.ScanConfig, stream pb.DiagnosticService_StartScanServer) error {
	ctx := stream.Context()

	// Start HTTP server for browser tests
	hs, _, err := httpserver.NewServer("")
	if err != nil {
		return fmt.Errorf("failed to create http server: %w", err)
	}
	serverURL, err := hs.Start("127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("failed to start http server: %w", err)
	}
	defer hs.Stop(context.Background())

	// Evidence collector
	var evidenceMu sync.Mutex
	var allEvidence []types.Evidence

	handler := func(ev types.ScanEvent) {
		// Convert and send to client
		pbEvent := convertScanEventToProto(ev)
		stream.Send(pbEvent)

		// Collect evidence internally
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

	// Build ScanConfig from protobuf
	scanConfig := types.ScanConfig{
		Probes:              make([]types.ProbeType, 0, len(config.GetProbes())),
		IncludeBrowserTests: config.GetIncludeBrowserTests(),
		IncludeWebRTCTests:  config.GetIncludeWebrtcTests(),
		ChromePath:          config.GetChromePath(),
	}
	for _, p := range config.GetProbes() {
		scanConfig.Probes = append(scanConfig.Probes, types.ProbeType(p))
	}

	// Run
	if err := sched.Run(ctx, scanConfig); err != nil {
		return err
	}

	// Correlate
	engine := correlation.NewEngine(nil)
	findings := engine.Correlate(allEvidence)

	// Build report
	diagReport := report.BuildReport(scanConfig, allEvidence, findings)

	// Send final report event
	// Proto ScanEvent does not have a report field, so we encode the report
	// as JSON in a synthetic final event with Type "report".
	reportEvent := makeReportEvent(diagReport)
	stream.Send(reportEvent)

	return nil
}

func (s *Server) GetReport(ctx context.Context, req *pb.ReportRequest) (*pb.DiagnosticReport, error) {
	return nil, status.Error(codes.Unimplemented, "GetReport: report caching not yet implemented")
}

// --- Conversion helpers ---

func convertScanEventToProto(ev types.ScanEvent) *pb.ScanEvent {
	pbEv := &pb.ScanEvent{
		ProbeId:  ev.ProbeID,
		Type:     string(ev.Type),
		Status:   string(ev.Status),
		Error:    ev.Error,
		Progress: float32(ev.Progress),
	}
	if ev.Evidence != nil {
		pbEv.Evidence = convertEvidenceToProto(ev.Evidence)
	}
	return pbEv
}

func convertEvidenceToProto(ev *types.Evidence) *pb.Evidence {
	dataJSON, _ := json.Marshal(ev.Data)
	return &pb.Evidence{
		Id:        ev.ID,
		ProbeType: string(ev.ProbeType),
		Timestamp: ev.Timestamp.Unix(),
		DataJson:  string(dataJSON),
		Metadata:  ev.Metadata,
	}
}

func convertFindingToProto(f types.Finding) *pb.Finding {
	return &pb.Finding{
		Id:            f.ID,
		Category:      string(f.Category),
		Severity:      string(f.Severity),
		Confidence:    float32(f.Confidence),
		Title:         f.Title,
		Explanation:   f.Explanation,
		EvidenceIds:   f.EvidenceIDs,
		CorrelatedIds: f.CorrelatedIDs,
	}
}

func convertSummaryToProto(s types.Summary) *pb.Summary {
	return &pb.Summary{
		OverallRisk:   string(s.OverallRisk),
		LeakCount:     int32(s.LeakCount),
		MismatchCount: int32(s.MismatchCount),
		VpnLikely:     s.VPNLikely,
	}
}

func convertScanConfigToProto(c types.ScanConfig) *pb.ScanConfig {
	probes := make([]string, 0, len(c.Probes))
	for _, p := range c.Probes {
		probes = append(probes, string(p))
	}
	return &pb.ScanConfig{
		Probes:              probes,
		IncludeBrowserTests: c.IncludeBrowserTests,
		IncludeWebrtcTests:  c.IncludeWebRTCTests,
		ChromePath:          c.ChromePath,
	}
}

func convertReportToProto(r *types.DiagnosticReport) *pb.DiagnosticReport {
	pbEvidence := make([]*pb.Evidence, 0, len(r.Evidence))
	for _, ev := range r.Evidence {
		pbEvidence = append(pbEvidence, convertEvidenceToProto(&ev))
	}

	pbFindings := make([]*pb.Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		pbFindings = append(pbFindings, convertFindingToProto(f))
	}

	return &pb.DiagnosticReport{
		ReportId:  r.ID,
		Timestamp: r.Timestamp.Unix(),
		Config:    convertScanConfigToProto(r.Config),
		Summary:   convertSummaryToProto(r.Summary),
		Findings:  pbFindings,
		Evidence:  pbEvidence,
	}
}

// makeReportEvent creates a synthetic ScanEvent to signal completion and
// deliver the final report.  The proto ScanEvent does not have a report
// field, so the report is JSON-encoded into Evidence.DataJson.
func makeReportEvent(r *types.DiagnosticReport) *pb.ScanEvent {
	pbReport := convertReportToProto(r)
	reportJSON, _ := json.Marshal(pbReport)
	return &pb.ScanEvent{
		ProbeId:  r.ID,
		Type:     "report",
		Status:   "completed",
		Progress: 1.0,
		Evidence: &pb.Evidence{
			Id:        r.ID,
			ProbeType: string(types.ProbeBrowser),
			DataJson:  string(reportJSON),
		},
	}
}
