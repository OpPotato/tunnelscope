package api

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/tunnelscope/probe-engine/internal/scan"
	"github.com/tunnelscope/probe-engine/pkg/types"
	pb "github.com/tunnelscope/probe-engine/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	goproto "google.golang.org/protobuf/proto"
)

type fakeStartScanStream struct {
	grpc.ServerStream
	ctx    context.Context
	events []*pb.ScanEvent
	send   func(*pb.ScanEvent) error
}

func (s *fakeStartScanStream) Context() context.Context {
	if s.ctx == nil {
		return context.Background()
	}
	return s.ctx
}

func (s *fakeStartScanStream) Send(ev *pb.ScanEvent) error {
	if s.send != nil {
		return s.send(ev)
	}
	s.events = append(s.events, ev)
	return nil
}

func (s *fakeStartScanStream) SetHeader(metadata.MD) error  { return nil }
func (s *fakeStartScanStream) SendHeader(metadata.MD) error { return nil }
func (s *fakeStartScanStream) SetTrailer(metadata.MD)       {}
func (s *fakeStartScanStream) SendMsg(any) error            { return nil }
func (s *fakeStartScanStream) RecvMsg(any) error            { return nil }

type apiFakeProbe struct {
	name types.ProbeType
	data map[string]interface{}
}

func (p apiFakeProbe) Name() types.ProbeType { return p.name }

func (p apiFakeProbe) Run(ctx context.Context) types.ProbeResult {
	now := time.Unix(100, 0).UTC()
	return types.ProbeResult{
		ProbeType:   p.name,
		Status:      types.ResultCompleted,
		StartedAt:   now,
		CompletedAt: now,
		Evidence: []types.Evidence{{
			ID:               "ev-" + string(p.name),
			ProbeType:        p.name,
			Source:           types.SourceSystem,
			ObservationLevel: types.ObservationNetworkSignal,
			Subject:          types.SubjectRoute,
			Summary:          "fake API probe evidence",
			Timestamp:        now,
			Data:             p.data,
		}},
	}
}

func TestServerRegistersReflection(t *testing.T) {
	grpcServer := newDiagnosticGRPCServer(NewServer())
	services := grpcServer.GetServiceInfo()
	if _, ok := services["diagnostic.DiagnosticService"]; !ok {
		t.Fatalf("registered services = %#v, want diagnostic.DiagnosticService", services)
	}
	if _, ok := services["grpc.reflection.v1alpha.ServerReflection"]; !ok {
		t.Fatalf("registered services = %#v, want grpc.reflection.v1alpha.ServerReflection", services)
	}
}

func TestHealthEndpoint(t *testing.T) {
	tmpDir := t.TempDir()
	socketPath := filepath.Join(tmpDir, "test.sock")

	server := NewServer()
	if err := server.Start(socketPath); err != nil {
		t.Fatalf("failed to start server: %v", err)
	}
	defer server.Stop()

	// Give server time to start
	time.Sleep(100 * time.Millisecond)

	conn, err := grpc.Dial("unix:"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("failed to connect: %v", err)
	}
	defer conn.Close()

	client := pb.NewDiagnosticServiceClient(conn)
	resp, err := client.Health(context.Background(), &pb.HealthRequest{})
	if err != nil {
		t.Fatalf("health check failed: %v", err)
	}

	if !resp.Healthy {
		t.Errorf("expected healthy=true, got false")
	}
	if resp.Version != version {
		t.Errorf("expected version='%s', got '%s'", version, resp.Version)
	}
}

func TestStartScan(t *testing.T) {
	tmpDir := t.TempDir()
	socketPath := filepath.Join(tmpDir, "test.sock")

	server := NewServer()
	if err := server.Start(socketPath); err != nil {
		t.Fatalf("failed to start server: %v", err)
	}
	defer server.Stop()

	time.Sleep(100 * time.Millisecond)

	conn, err := grpc.Dial("unix:"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("failed to connect: %v", err)
	}
	defer conn.Close()

	client := pb.NewDiagnosticServiceClient(conn)
	stream, err := client.StartScan(context.Background(), &pb.ScanConfig{
		Probes:              []string{"ip"},
		IncludeBrowserTests: false,
		IncludeWebrtcTests:  false,
	})
	if err != nil {
		t.Fatalf("StartScan failed: %v", err)
	}

	var finalReportFound bool
	var eventCount int
	for {
		ev, err := stream.Recv()
		if err != nil {
			break
		}
		eventCount++
		if ev.GetEventType() == string(types.EventScanCompleted) && ev.GetStatus() == string(types.StatusCompleted) {
			finalReportFound = true
			if ev.GetReport() == nil {
				t.Errorf("final report event missing report payload")
			}
			if ev.GetEvidence() != nil {
				t.Errorf("final report event should not use evidence payload")
			}
		}
	}

	if eventCount == 0 {
		t.Errorf("expected at least one event, got none")
	}
	if !finalReportFound {
		t.Errorf("expected final report event, but none received")
	}
}

func TestGetReportNotImplemented(t *testing.T) {
	tmpDir := t.TempDir()
	socketPath := filepath.Join(tmpDir, "test.sock")

	server := NewServer()
	if err := server.Start(socketPath); err != nil {
		t.Fatalf("failed to start server: %v", err)
	}
	defer server.Stop()

	time.Sleep(100 * time.Millisecond)

	conn, err := grpc.Dial("unix:"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("failed to connect: %v", err)
	}
	defer conn.Close()

	client := pb.NewDiagnosticServiceClient(conn)
	_, err = client.GetReport(context.Background(), &pb.ReportRequest{ReportId: "test-id"})
	if err == nil {
		t.Fatalf("expected GetReport to return error, got nil")
	}
	if status.Code(err) != codes.Unimplemented {
		t.Errorf("expected code Unimplemented, got %v", status.Code(err))
	}
}

func TestMakeReportEventUsesReportPayload(t *testing.T) {
	report := &types.DiagnosticReport{
		ID:        "report-1",
		Timestamp: time.Unix(100, 0).UTC(),
		Summary:   types.Summary{OverallRisk: types.RiskLow},
		Evidence: []types.Evidence{{
			ID:               "ev-1",
			ProbeType:        types.ProbeDNS,
			Source:           types.SourceIPAPI,
			ObservationLevel: types.ObservationConfirmedExternal,
			Subject:          types.SubjectDNSResolver,
			Summary:          "resolver observed",
			Timestamp:        time.Unix(99, 0).UTC(),
		}},
	}

	ev, err := makeReportEvent(report)
	if err != nil {
		t.Fatalf("make report event: %v", err)
	}
	if ev.GetEventType() != string(types.EventScanCompleted) {
		t.Fatalf("event type = %q, want %q", ev.GetEventType(), types.EventScanCompleted)
	}
	if ev.GetReport() == nil {
		t.Fatal("expected report payload")
	}
	if ev.GetEvidence() != nil {
		t.Fatal("final report event must not use fake evidence payload")
	}
}

func TestStartScanUsesInjectedRunnerFactoryWhileDefaultProbesAreTask5(t *testing.T) {
	server := NewServer()
	server.runnerFactory = func() scanRunner {
		return scan.NewRunner(scan.WithProbeFactory(func(config types.ScanConfig, emit func(types.ScanEvent)) []scan.Probe {
			return []scan.Probe{apiFakeProbe{name: types.ProbeIP, data: map[string]interface{}{"ok": true}}}
		}))
	}

	stream := &fakeStartScanStream{ctx: context.Background()}
	err := server.StartScan(&pb.ScanConfig{Probes: []string{string(types.ProbeIP)}}, stream)
	if err != nil {
		t.Fatalf("StartScan: %v", err)
	}

	var sawProbeResult bool
	var sawReport bool
	for _, ev := range stream.events {
		if ev.GetResult() != nil && ev.GetResult().GetProbeType() == string(types.ProbeIP) {
			sawProbeResult = true
		}
		if ev.GetReport() != nil && len(ev.GetReport().GetProbeResults()) == 1 {
			sawReport = true
		}
	}
	if !sawProbeResult {
		t.Fatal("expected injected runner probe result event")
	}
	if !sawReport {
		t.Fatal("expected final report from injected runner")
	}
}

func TestRunStandaloneScanUsesInjectedRunnerFactoryWhileDefaultProbesAreTask5(t *testing.T) {
	orig := newScanRunner
	t.Cleanup(func() { newScanRunner = orig })
	newScanRunner = func() scanRunner {
		return scan.NewRunner(scan.WithProbeFactory(func(config types.ScanConfig, emit func(types.ScanEvent)) []scan.Probe {
			return []scan.Probe{apiFakeProbe{name: types.ProbeDNS, data: map[string]interface{}{"ok": true}}}
		}))
	}

	report, err := RunStandaloneScan(context.Background(), types.ScanConfig{Probes: []types.ProbeType{types.ProbeDNS}})
	if err != nil {
		t.Fatalf("RunStandaloneScan: %v", err)
	}
	if report == nil {
		t.Fatal("expected report")
	}
	if len(report.ProbeResults) != 1 {
		t.Fatalf("probe results = %d, want 1", len(report.ProbeResults))
	}
}

func TestStartScanReturnsFirstSendError(t *testing.T) {
	sendErr := errors.New("send failed")
	server := NewServer()

	err := server.StartScan(&pb.ScanConfig{}, &fakeStartScanStream{
		ctx: context.Background(),
		send: func(*pb.ScanEvent) error {
			return sendErr
		},
	})
	if !errors.Is(err, sendErr) {
		t.Fatalf("StartScan error = %v, want %v", err, sendErr)
	}
}

func TestConvertScanEventToProtoReturnsMarshalError(t *testing.T) {
	_, err := convertScanEventToProto(types.ScanEvent{
		EventType: types.EventProbeCompleted,
		Evidence: &types.Evidence{
			ID:        "ev-bad",
			ProbeType: types.ProbeDNS,
			Data: map[string]interface{}{
				"unmarshalable": make(chan int),
			},
		},
	})
	if err == nil {
		t.Fatal("expected marshal error")
	}
}

func TestStartScanRejectsNegativeTimeouts(t *testing.T) {
	server := NewServer()

	err := server.StartScan(&pb.ScanConfig{ProbeTimeoutSeconds: -1}, &fakeStartScanStream{ctx: context.Background()})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("probe timeout error code = %v, want %v (err=%v)", status.Code(err), codes.InvalidArgument, err)
	}

	err = server.StartScan(&pb.ScanConfig{TotalTimeoutSeconds: -1}, &fakeStartScanStream{ctx: context.Background()})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("total timeout error code = %v, want %v (err=%v)", status.Code(err), codes.InvalidArgument, err)
	}
}

func TestConvertScanConfigFromProtoTracksProviderPresence(t *testing.T) {
	absent, err := convertScanConfigFromProto(&pb.ScanConfig{})
	if err != nil {
		t.Fatalf("convert absent config: %v", err)
	}
	if absent.ExternalProvidersConfigured {
		t.Fatal("absent external_providers_enabled marked configured")
	}
	if absent.LocalFallbackConfigured {
		t.Fatal("absent local_fallback_enabled marked configured")
	}

	explicit, err := convertScanConfigFromProto(&pb.ScanConfig{
		ExternalProvidersEnabled: goproto.Bool(false),
		LocalFallbackEnabled:     goproto.Bool(false),
	})
	if err != nil {
		t.Fatalf("convert explicit config: %v", err)
	}
	if !explicit.ExternalProvidersConfigured {
		t.Fatal("explicit external_providers_enabled not marked configured")
	}
	if !explicit.LocalFallbackConfigured {
		t.Fatal("explicit local_fallback_enabled not marked configured")
	}
	if explicit.ExternalProvidersEnabled {
		t.Fatal("explicit external_providers_enabled=false converted to true")
	}
	if explicit.LocalFallbackEnabled {
		t.Fatal("explicit local_fallback_enabled=false converted to true")
	}
}
