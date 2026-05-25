package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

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
	scanConfig, err := convertScanConfigFromProto(config)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var sendMu sync.Mutex
	var firstSendErr error
	recordSendErr := func(err error) {
		sendMu.Lock()
		defer sendMu.Unlock()
		if firstSendErr == nil {
			firstSendErr = err
			cancel()
		}
	}
	getSendErr := func() error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return firstSendErr
	}

	runner := s.newRunner()
	_, err = runner.Run(runCtx, scanConfig, func(ev types.ScanEvent) {
		pbEvent, convertErr := convertScanEventToProto(ev)
		if convertErr != nil {
			recordSendErr(convertErr)
			return
		}
		if sendErr := stream.Send(pbEvent); sendErr != nil {
			recordSendErr(sendErr)
		}
	})

	if sendErr := getSendErr(); sendErr != nil && (err == nil || errors.Is(err, context.Canceled)) {
		return sendErr
	}
	return err
}

func (s *Server) GetReport(ctx context.Context, req *pb.ReportRequest) (*pb.DiagnosticReport, error) {
	return nil, status.Error(codes.Unimplemented, "GetReport: report caching not yet implemented")
}

// --- Conversion helpers ---

func convertScanEventToProto(ev types.ScanEvent) (*pb.ScanEvent, error) {
	pbEv := &pb.ScanEvent{
		ProbeId:   ev.ProbeID,
		Type:      string(ev.Type),
		Status:    string(ev.Status),
		Error:     ev.Error,
		Progress:  float32(ev.Progress),
		EventType: string(ev.EventType),
	}
	if ev.Evidence != nil {
		pbEvidence, err := convertEvidenceToProto(ev.Evidence)
		if err != nil {
			return nil, err
		}
		pbEv.Evidence = pbEvidence
	}
	if ev.Result != nil {
		pbResult, err := convertProbeResultToProto(ev.Result)
		if err != nil {
			return nil, err
		}
		pbEv.Result = pbResult
	}
	if ev.Report != nil {
		pbReport, err := convertReportToProto(ev.Report)
		if err != nil {
			return nil, err
		}
		pbEv.Report = pbReport
	}
	return pbEv, nil
}

func convertEvidenceToProto(ev *types.Evidence) (*pb.Evidence, error) {
	dataJSON, err := json.Marshal(ev.Data)
	if err != nil {
		return nil, fmt.Errorf("convert evidence %q data_json: %w", ev.ID, err)
	}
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
	}, nil
}

func convertProbeResultToProto(r *types.ProbeResult) (*pb.ProbeResult, error) {
	pbEvidence := make([]*pb.Evidence, 0, len(r.Evidence))
	for i := range r.Evidence {
		pbEv, err := convertEvidenceToProto(&r.Evidence[i])
		if err != nil {
			return nil, err
		}
		pbEvidence = append(pbEvidence, pbEv)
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
	}, nil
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
	var externalProvidersEnabled *bool
	if c.ExternalProvidersConfigured {
		externalProvidersEnabled = &c.ExternalProvidersEnabled
	}
	var localFallbackEnabled *bool
	if c.LocalFallbackConfigured {
		localFallbackEnabled = &c.LocalFallbackEnabled
	}
	return &pb.ScanConfig{
		Probes:                   probes,
		IncludeBrowserTests:      c.IncludeBrowserTests,
		IncludeWebrtcTests:       c.IncludeWebRTCTests,
		ChromePath:               c.ChromePath,
		IncludeWebkitTests:       c.IncludeWebKitTests,
		DnsProvider:              c.DNSProvider,
		ExternalProvidersEnabled: externalProvidersEnabled,
		LocalFallbackEnabled:     localFallbackEnabled,
		ProbeTimeoutSeconds:      int32(c.ProbeTimeout / time.Second),
		TotalTimeoutSeconds:      int32(c.TotalTimeout / time.Second),
	}
}

func convertScanConfigFromProto(config *pb.ScanConfig) (types.ScanConfig, error) {
	if config == nil {
		return types.ScanConfig{}, nil
	}
	if config.GetProbeTimeoutSeconds() < 0 {
		return types.ScanConfig{}, fmt.Errorf("probe_timeout_seconds must be non-negative")
	}
	if config.GetTotalTimeoutSeconds() < 0 {
		return types.ScanConfig{}, fmt.Errorf("total_timeout_seconds must be non-negative")
	}

	scanConfig := types.ScanConfig{
		Probes:                      make([]types.ProbeType, 0, len(config.GetProbes())),
		IncludeBrowserTests:         config.GetIncludeBrowserTests(),
		IncludeWebRTCTests:          config.GetIncludeWebrtcTests(),
		ChromePath:                  config.GetChromePath(),
		DNSProvider:                 config.GetDnsProvider(),
		ExternalProvidersEnabled:    config.GetExternalProvidersEnabled(),
		ExternalProvidersConfigured: config.ExternalProvidersEnabled != nil,
		LocalFallbackEnabled:        config.GetLocalFallbackEnabled(),
		LocalFallbackConfigured:     config.LocalFallbackEnabled != nil,
		IncludeWebKitTests:          config.GetIncludeWebkitTests(),
		ProbeTimeout:                time.Duration(config.GetProbeTimeoutSeconds()) * time.Second,
		TotalTimeout:                time.Duration(config.GetTotalTimeoutSeconds()) * time.Second,
	}
	for _, p := range config.GetProbes() {
		scanConfig.Probes = append(scanConfig.Probes, types.ProbeType(p))
	}
	return scanConfig, nil
}

func convertReportToProto(r *types.DiagnosticReport) (*pb.DiagnosticReport, error) {
	pbEvidence := make([]*pb.Evidence, 0, len(r.Evidence))
	for _, ev := range r.Evidence {
		pbEv, err := convertEvidenceToProto(&ev)
		if err != nil {
			return nil, err
		}
		pbEvidence = append(pbEvidence, pbEv)
	}

	pbFindings := make([]*pb.Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		pbFindings = append(pbFindings, convertFindingToProto(f))
	}

	pbProbeResults := make([]*pb.ProbeResult, 0, len(r.ProbeResults))
	for i := range r.ProbeResults {
		pbResult, err := convertProbeResultToProto(&r.ProbeResults[i])
		if err != nil {
			return nil, err
		}
		pbProbeResults = append(pbProbeResults, pbResult)
	}

	pbObservedSignals := make([]*pb.Evidence, 0, len(r.ObservedSignals))
	for i := range r.ObservedSignals {
		pbSignal, err := convertEvidenceToProto(&r.ObservedSignals[i])
		if err != nil {
			return nil, err
		}
		pbObservedSignals = append(pbObservedSignals, pbSignal)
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
	}, nil
}

// makeReportEvent creates a typed final ScanEvent that carries the report payload.
func makeReportEvent(r *types.DiagnosticReport) (*pb.ScanEvent, error) {
	pbReport, err := convertReportToProto(r)
	if err != nil {
		return nil, err
	}
	return &pb.ScanEvent{
		EventType: string(types.EventScanCompleted),
		ProbeId:   r.ID,
		Type:      "report",
		Status:    string(types.StatusCompleted),
		Progress:  1.0,
		Report:    pbReport,
	}, nil
}
