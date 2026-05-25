package api

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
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
