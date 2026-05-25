package api

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	pb "github.com/tunnelscope/probe-engine/proto"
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
		if ev.GetType() == "report" && ev.GetStatus() == "completed" {
			finalReportFound = true
			if ev.GetEvidence() == nil || ev.GetEvidence().GetDataJson() == "" {
				t.Errorf("final report event missing evidence data_json")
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
