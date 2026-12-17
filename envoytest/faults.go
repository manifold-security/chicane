//go:build integration

package envoytest

import (
	"sync/atomic"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	Healthy int32 = iota
	Unavailable
	Stall
)

// FaultProcessor samples Mode once per stream. Counters span all mode changes.
type FaultProcessor struct {
	extprocv3.ExternalProcessorServer
	T           *testing.T
	Mode        atomic.Int32
	Unavailable atomic.Int64
	Stalled     atomic.Int64
	Canceled    atomic.Int64
	Fallback    atomic.Int64
}

func (p *FaultProcessor) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	switch p.Mode.Load() {
	case Healthy:
		return p.ExternalProcessorServer.Process(stream)
	case Unavailable:
		p.Unavailable.Add(1)
		return status.Error(codes.Unavailable, "injected processor outage")
	case Stall:
		p.Stalled.Add(1)
		select {
		case <-stream.Context().Done():
			p.Canceled.Add(1)
			return stream.Context().Err()
		case <-time.After(3 * time.Second):
			p.Fallback.Add(1)
			p.T.Error("Envoy did not cancel the stalled processor stream within 3 s")
			return status.Error(codes.DeadlineExceeded, "stall safeguard")
		}
	default:
		p.T.Error("unknown processor fault")
		return status.Error(codes.Internal, "unknown processor fault")
	}
}
