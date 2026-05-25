package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tunnelscope/probe-engine/internal/api"
	"github.com/tunnelscope/probe-engine/pkg/types"
)

func main() {
	runScan := flag.Bool("run-scan", false, "Run a standalone scan and output JSON report")
	outputPath := flag.String("output", "", "Path to write JSON report (default: stdout)")
	flag.Parse()

	if *runScan {
		if err := runStandaloneScan(*outputPath); err != nil {
			fmt.Fprintf(os.Stderr, "Scan failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Normal server mode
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

func runStandaloneScan(outputPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	config := types.ScanConfig{
		Probes:              []types.ProbeType{}, // empty means all
		IncludeBrowserTests: true,
		IncludeWebRTCTests:  true,
	}

	report, err := api.RunStandaloneScan(ctx, config)
	if err != nil {
		return err
	}

	reportJSON, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal report: %w", err)
	}

	if outputPath != "" {
		if err := os.WriteFile(outputPath, reportJSON, 0644); err != nil {
			return fmt.Errorf("failed to write report: %w", err)
		}
	} else {
		fmt.Println(string(reportJSON))
	}

	return nil
}
