package dns

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

var errProviderUnavailable = errors.New("dns leak provider unavailable")

type DNSLeakProvider interface {
	Name() string
	Observe(ctx context.Context) (*DNSLeakObservation, error)
}

type DNSLeakObservation struct {
	Provider         string                 `json:"provider"`
	TestID           string                 `json:"test_id,omitempty"`
	ResolverIPs      []string               `json:"resolver_ips"`
	ResolverGeo      map[string]string      `json:"resolver_geo,omitempty"`
	Raw              map[string]interface{} `json:"raw,omitempty"`
	ObservationLevel types.ObservationLevel `json:"observation_level"`
	Source           types.EvidenceSource   `json:"source"`
	ConfidenceBasis  string                 `json:"confidence_basis"`
	Caveats          []string               `json:"caveats,omitempty"`
}

func generateNonce(length int) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}
