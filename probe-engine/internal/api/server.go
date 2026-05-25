package api

import (
	"context"
	"fmt"
	"net"
	"os"

	"github.com/tunnelscope/probe-engine/internal/scan"
	"github.com/tunnelscope/probe-engine/pkg/types"
	pb "github.com/tunnelscope/probe-engine/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

const version = "0.1.0"

type scanRunner interface {
	Run(context.Context, types.ScanConfig, func(types.ScanEvent)) (*types.DiagnosticReport, error)
}

var newScanRunner = func() scanRunner {
	return scan.NewRunner()
}

type Server struct {
	pb.UnimplementedDiagnosticServiceServer
	listener      net.Listener
	grpc          *grpc.Server
	runnerFactory func() scanRunner
}

func NewServer() *Server {
	return &Server{}
}

func (s *Server) newRunner() scanRunner {
	if s.runnerFactory != nil {
		return s.runnerFactory()
	}
	return newScanRunner()
}

func newDiagnosticGRPCServer(service pb.DiagnosticServiceServer) *grpc.Server {
	grpcServer := grpc.NewServer()
	pb.RegisterDiagnosticServiceServer(grpcServer, service)
	reflection.Register(grpcServer)
	return grpcServer
}

func (s *Server) Start(socketPath string) error {
	// Remove existing socket
	os.Remove(socketPath)

	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("failed to listen on unix socket: %w", err)
	}

	s.listener = listener
	s.grpc = newDiagnosticGRPCServer(s)

	go func() {
		if err := s.grpc.Serve(listener); err != nil {
			fmt.Fprintf(os.Stderr, "gRPC server error: %v\n", err)
		}
	}()

	return nil
}

func (s *Server) Stop() {
	if s.grpc != nil {
		s.grpc.GracefulStop()
	}
	if s.listener != nil {
		s.listener.Close()
	}
}
