package ip

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func TestProbeName(t *testing.T) {
	p := NewProbe()
	if p.Name() != types.ProbeIP {
		t.Errorf("expected name %s, got %s", types.ProbeIP, p.Name())
	}
}

func TestProbeCreation(t *testing.T) {
	p := NewProbe()
	if p == nil {
		t.Fatal("expected probe, got nil")
	}
	if p.client == nil {
		t.Error("expected HTTP client to be initialized")
	}
}

func TestRunReturnsProbeResultWithEvidence(t *testing.T) {
	p := NewProbe()
	p.client.Transport = providerTransport(func(req *http.Request) (*http.Response, error) {
		return jsonResponse(req, http.StatusOK, `{"ip":"203.0.113.7","org":"Example ISP"}`), nil
	})

	result := p.Run(context.Background())
	if result.Status != types.ResultCompleted && result.Status != types.ResultDegraded {
		t.Fatalf("status = %q error=%q", result.Status, result.Error)
	}
	if len(result.Evidence) == 0 {
		t.Fatal("expected evidence")
	}
	if result.Evidence[0].Source == "" {
		t.Fatal("expected evidence source")
	}
	if result.Evidence[0].Subject == "" {
		t.Fatal("expected evidence subject")
	}
}

func TestRunReturnsDegradedWhenFallbackProviderSucceeds(t *testing.T) {
	p := NewProbe()
	p.client.Transport = providerTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "ipinfo.io" {
			return jsonResponse(req, http.StatusBadGateway, `{"error":"provider unavailable"}`), nil
		}
		return jsonResponse(req, http.StatusOK, `{"query":"203.0.113.8","isp":"Fallback ISP"}`), nil
	})

	result := p.Run(context.Background())
	if result.Status != types.ResultDegraded {
		t.Fatalf("status = %q error=%q", result.Status, result.Error)
	}
	if len(result.Evidence) == 0 {
		t.Fatal("expected evidence")
	}
}

type providerTransport func(*http.Request) (*http.Response, error)

func (f providerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func jsonResponse(req *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}
