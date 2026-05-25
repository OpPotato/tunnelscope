package api

import (
	"context"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

// RunStandaloneScan executes a complete scan without requiring gRPC.
func RunStandaloneScan(ctx context.Context, scanConfig types.ScanConfig) (*types.DiagnosticReport, error) {
	runner := newScanRunner()
	return runner.Run(ctx, scanConfig, func(types.ScanEvent) {})
}
