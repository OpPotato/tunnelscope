package scheduler

import (
	"context"
	"github.com/tunnelscope/probe-engine/pkg/types"
)

type Probe interface {
	Name() types.ProbeType
	Run(ctx context.Context) (*types.Evidence, error)
}

type ResultHandler func(event types.ScanEvent)
