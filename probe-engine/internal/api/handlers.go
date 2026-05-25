package api

import (
	"context"
	"encoding/json"
	"time"

	"github.com/tunnelscope/probe-engine/internal/scan"
	"github.com/tunnelscope/probe-engine/pkg/types"
	pb "github.com/tunnelscope/probe-engine/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *Server) Health(ctx context.Context, req *pb.HealthRequest) (*pb.HealthResponse, error) {
	return &pb.HealthResponse{
		Healthy: true,
		Version: version,
	}, nil
}

func (s *Server) StartScan(config *pb.ScanConfig, stream pb.DiagnosticService_StartScanServer) error {
	ctx := stream.Context()
	scanConfig := convertScanConfigFromProto(config)
	runner := scan.NewRunner()
	_, err := runner.Run(ctx, scanConfig, func(ev types.ScanEvent) {
		if sendErr := stream.Send(convertScanEventToProto(ev)); sendErr != nil {
			// Stream cancellation is observed through ctx; keep callback non-blocking here.
		}
	})
	return err
}

func (s *Server) GetReport(ctx context.Context, req *pb.ReportRequest) (*pb.DiagnosticReport, error) {
	return nil, status.Error(codes.Unimplemented, "GetReport: report caching not yet implemented")
}

// --- Conversion helpers ---

func convertScanEventToProto(ev types.ScanEvent) *pb.ScanEvent {
	pbEv := &pb.ScanEvent{
		ProbeId:   ev.ProbeID,
		Type:      string(ev.Type),
		Status:    string(ev.Status),
		Error:     ev.Error,
		Progress:  float32(ev.Progress),
		EventType: string(ev.EventType),
	}
	if ev.Evidence != nil {
		pbEv.Evidence = convertEvidenceToProto(ev.Evidence)
	}
	if ev.Result != nil {
		pbEv.Result = convertProbeResultToProto(ev.Result)
	}
	if ev.Report != nil {
		pbEv.Report = convertReportToProto(ev.Report)
	}
	return pbEv
}

func convertEvidenceToProto(ev *types.Evidence) *pb.Evidence {
	dataJSON, _ := json.Marshal(ev.Data)
	return &pb.Evidence{
		Id:               ev.ID,
		ProbeType:        string(ev.ProbeType),
		Timestamp:        ev.Timestamp.Unix(),
		DataJson:         string(dataJSON),
		Metadata:         ev.Metadata,
		Source:           string(ev.Source),
		ObservationLevel: string(ev.ObservationLevel),
		Subject:          string(ev.Subject),
		Summary:          ev.Summary,
	}
}

func convertProbeResultToProto(r *types.ProbeResult) *pb.ProbeResult {
	pbEvidence := make([]*pb.Evidence, 0, len(r.Evidence))
	for i := range r.Evidence {
		pbEvidence = append(pbEvidence, convertEvidenceToProto(&r.Evidence[i]))
	}

	return &pb.ProbeResult{
		ProbeType:   string(r.ProbeType),
		Status:      string(r.Status),
		Provider:    r.Provider,
		StartedAt:   r.StartedAt.Unix(),
		CompletedAt: r.CompletedAt.Unix(),
		DurationMs:  r.DurationMS,
		Evidence:    pbEvidence,
		Warnings:    r.Warnings,
		Error:       r.Error,
	}
}

func convertFindingToProto(f types.Finding) *pb.Finding {
	return &pb.Finding{
		Id:              f.ID,
		Category:        string(f.Category),
		Severity:        string(f.Severity),
		Confidence:      float32(f.Confidence),
		Title:           f.Title,
		Explanation:     f.Explanation,
		EvidenceIds:     f.EvidenceIDs,
		CorrelatedIds:   f.CorrelatedIDs,
		ConfidenceBasis: f.ConfidenceBasis,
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
		Probes:                   probes,
		IncludeBrowserTests:      c.IncludeBrowserTests,
		IncludeWebrtcTests:       c.IncludeWebRTCTests,
		ChromePath:               c.ChromePath,
		IncludeWebkitTests:       c.IncludeWebKitTests,
		DnsProvider:              c.DNSProvider,
		ExternalProvidersEnabled: c.ExternalProvidersEnabled,
		LocalFallbackEnabled:     c.LocalFallbackEnabled,
		ProbeTimeoutSeconds:      int32(c.ProbeTimeout / time.Second),
		TotalTimeoutSeconds:      int32(c.TotalTimeout / time.Second),
	}
}

func convertScanConfigFromProto(config *pb.ScanConfig) types.ScanConfig {
	if config == nil {
		return types.ScanConfig{}
	}

	scanConfig := types.ScanConfig{
		Probes:                   make([]types.ProbeType, 0, len(config.GetProbes())),
		IncludeBrowserTests:      config.GetIncludeBrowserTests(),
		IncludeWebRTCTests:       config.GetIncludeWebrtcTests(),
		ChromePath:               config.GetChromePath(),
		DNSProvider:              config.GetDnsProvider(),
		ExternalProvidersEnabled: config.GetExternalProvidersEnabled(),
		LocalFallbackEnabled:     config.GetLocalFallbackEnabled(),
		IncludeWebKitTests:       config.GetIncludeWebkitTests(),
		ProbeTimeout:             time.Duration(config.GetProbeTimeoutSeconds()) * time.Second,
		TotalTimeout:             time.Duration(config.GetTotalTimeoutSeconds()) * time.Second,
	}
	for _, p := range config.GetProbes() {
		scanConfig.Probes = append(scanConfig.Probes, types.ProbeType(p))
	}
	return scanConfig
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

	pbProbeResults := make([]*pb.ProbeResult, 0, len(r.ProbeResults))
	for i := range r.ProbeResults {
		pbProbeResults = append(pbProbeResults, convertProbeResultToProto(&r.ProbeResults[i]))
	}

	pbObservedSignals := make([]*pb.Evidence, 0, len(r.ObservedSignals))
	for i := range r.ObservedSignals {
		pbObservedSignals = append(pbObservedSignals, convertEvidenceToProto(&r.ObservedSignals[i]))
	}

	return &pb.DiagnosticReport{
		ReportId:        r.ID,
		Timestamp:       r.Timestamp.Unix(),
		Config:          convertScanConfigToProto(r.Config),
		Summary:         convertSummaryToProto(r.Summary),
		Findings:        pbFindings,
		Evidence:        pbEvidence,
		ProbeResults:    pbProbeResults,
		ObservedSignals: pbObservedSignals,
		Limitations:     r.Limitations,
		RawJson:         r.RawJSON,
	}
}

// makeReportEvent creates a typed final ScanEvent that carries the report payload.
func makeReportEvent(r *types.DiagnosticReport) *pb.ScanEvent {
	return &pb.ScanEvent{
		EventType: string(types.EventScanCompleted),
		ProbeId:   r.ID,
		Type:      "report",
		Status:    string(types.StatusCompleted),
		Progress:  1.0,
		Report:    convertReportToProto(r),
	}
}
