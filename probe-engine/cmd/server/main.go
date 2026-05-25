package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/tunnelscope/probe-engine/internal/api"
)

func main() {
	socketPath := "/tmp/tunnelscope-probe.sock"
	if path := os.Getenv("TUNNELSCOPE_SOCKET"); path != "" {
		socketPath = path
	}

	server := api.NewServer()
	if err := server.Start(socketPath); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start server: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Probe engine listening on %s\n", socketPath)

	// Wait for interrupt
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	fmt.Println("Shutting down...")
	server.Stop()
}
