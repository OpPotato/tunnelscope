package scheduler

import (
	"context"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

type Probe interface {
	Name() types.ProbeType
	Run(ctx context.Context) types.ProbeResult
}

type ResultHandler func(types.ScanEvent)
