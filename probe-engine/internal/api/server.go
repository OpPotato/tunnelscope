package api

import (
	"fmt"
	"net"
	"os"

	"google.golang.org/grpc"
	pb "github.com/tunnelscope/probe-engine/proto"
)

const version = "0.1.0"

type Server struct {
	pb.UnimplementedDiagnosticServiceServer
	listener net.Listener
	grpc     *grpc.Server
}

func NewServer() *Server {
	return &Server{}
}

func (s *Server) Start(socketPath string) error {
	// Remove existing socket
	os.Remove(socketPath)

	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("failed to listen on unix socket: %w", err)
	}

	s.listener = listener
	s.grpc = grpc.NewServer()
	pb.RegisterDiagnosticServiceServer(s.grpc, s)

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
