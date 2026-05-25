package api

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
	pb "github.com/tunnelscope/probe-engine/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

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

	ev := makeReportEvent(report)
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
