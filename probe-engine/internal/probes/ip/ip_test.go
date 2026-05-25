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
	evidence := result.Evidence[0]
	if evidence.Source != types.SourceSystem {
		t.Fatalf("source = %q, want %q", evidence.Source, types.SourceSystem)
	}
	if evidence.Subject != types.SubjectExternalIP {
		t.Fatalf("subject = %q, want %q", evidence.Subject, types.SubjectExternalIP)
	}
	if evidence.ObservationLevel != types.ObservationNetworkSignal {
		t.Fatalf("observation = %q, want %q", evidence.ObservationLevel, types.ObservationNetworkSignal)
	}
	if evidence.Metadata["sources"] != "ipinfo.io;ip-api.com" {
		t.Fatalf("metadata sources = %q, want %q", evidence.Metadata["sources"], "ipinfo.io;ip-api.com")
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
	evidence := result.Evidence[0]
	if evidence.Subject != types.SubjectExternalIP {
		t.Fatalf("subject = %q, want %q", evidence.Subject, types.SubjectExternalIP)
	}
	if evidence.ObservationLevel != types.ObservationNetworkSignal {
		t.Fatalf("observation = %q, want %q", evidence.ObservationLevel, types.ObservationNetworkSignal)
	}
}

func TestRunReturnsFailedWhenNoProviderSucceeds(t *testing.T) {
	p := NewProbe()
	p.client.Transport = providerTransport(func(req *http.Request) (*http.Response, error) {
		return jsonResponse(req, http.StatusBadGateway, `{"error":"provider unavailable"}`), nil
	})

	result := p.Run(context.Background())
	if result.Status != types.ResultFailed {
		t.Fatalf("status = %q error=%q, want %q", result.Status, result.Error, types.ResultFailed)
	}
	if result.Error == "" {
		t.Fatal("expected error")
	}
	if len(result.Evidence) != 0 {
		t.Fatalf("evidence count = %d, want 0", len(result.Evidence))
	}
}

func TestRunSkipsWithoutHTTPRequestsWhenExternalProvidersDisabled(t *testing.T) {
	p := NewProbe(WithExternalProvidersEnabled(false))
	p.client.Transport = providerTransport(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected external provider request to %s", req.URL.String())
		return nil, nil
	})

	result := p.Run(context.Background())
	if result.Status != types.ResultSkipped {
		t.Fatalf("status = %q, want %q", result.Status, types.ResultSkipped)
	}
	if len(result.Evidence) != 0 {
		t.Fatalf("evidence count = %d, want 0", len(result.Evidence))
	}
	if len(result.Warnings) == 0 || !strings.Contains(result.Warnings[0], "external IP providers disabled") {
		t.Fatalf("warnings = %v, want external provider disabled warning", result.Warnings)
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
