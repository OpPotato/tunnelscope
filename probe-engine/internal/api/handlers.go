package api

import (
	"context"
	pb "github.com/tunnelscope/probe-engine/proto"
)

func (s *Server) Health(ctx context.Context, req *pb.HealthRequest) (*pb.HealthResponse, error) {
	return &pb.HealthResponse{
		Healthy: true,
		Version: version,
	}, nil
}

func (s *Server) StartScan(config *pb.ScanConfig, stream pb.DiagnosticService_StartScanServer) error {
	// Placeholder - will be implemented in Task 21
	return nil
}

func (s *Server) GetReport(ctx context.Context, req *pb.ReportRequest) (*pb.DiagnosticReport, error) {
	// Placeholder - will be implemented in Task 21
	return nil, nil
}
