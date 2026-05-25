package dns

import (
	"reflect"
	"testing"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func TestProbeName(t *testing.T) {
	p := NewProbe()
	if p.Name() != types.ProbeDNS {
		t.Errorf("expected name %s, got %s", types.ProbeDNS, p.Name())
	}
}

func TestParseScutilOutput(t *testing.T) {
	sample := `
DNS configuration

resolver #1
  nameserver[0] : 192.168.1.1
  nameserver[1] : 8.8.8.8
  if_index : 12 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  nameserver[0] : 127.0.0.1
  port     : 53
`
	resolvers := parseScutilOutput(sample)
	expected := []string{"192.168.1.1", "8.8.8.8", "127.0.0.1"}

	if len(resolvers) != len(expected) {
		t.Fatalf("expected %d resolvers, got %d: %v", len(expected), len(resolvers), resolvers)
	}

	for i, exp := range expected {
		if resolvers[i] != exp {
			t.Errorf("expected resolver[%d] = %s, got %s", i, exp, resolvers[i])
		}
	}
}

func TestParseScutilOutputPlainNameserver(t *testing.T) {
	sample := `
resolver #1
  nameserver : 10.0.0.1
`
	resolvers := parseScutilOutput(sample)
	expected := []string{"10.0.0.1"}

	if !reflect.DeepEqual(resolvers, expected) {
		t.Errorf("expected %v, got %v", expected, resolvers)
	}
}
