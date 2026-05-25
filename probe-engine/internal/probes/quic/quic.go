package quic

import (
	"context"
	"crypto/tls"
	"fmt"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/tunnelscope/probe-engine/pkg/types"
)

const probeName = types.ProbeQUIC

// QUICDialer interface for testing
 type QUICDialer interface {
	 DialAddr(ctx context.Context, addr string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error)
 }

// defaultDialer wraps the real quic.DialAddr
 type defaultDialer struct{}

 func (d *defaultDialer) DialAddr(ctx context.Context, addr string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error) {
	 return quic.DialAddr(ctx, addr, tlsConfig, config)
 }

 type Probe struct {
	 dialer    QUICDialer
	 target    string
 }

 func NewProbe() *Probe {
	 return &Probe{
		 dialer: &defaultDialer{},
		 target: "cloudflare-quic.com:443",
	 }
 }

 func (p *Probe) Name() types.ProbeType {
	 return probeName
 }

 func (p *Probe) Run(ctx context.Context) (*types.Evidence, error) {
	 data := make(map[string]interface{})
	 data["target"] = p.target

	 // Attempt QUIC dial
	 tlsConfig := &tls.Config{
		 NextProtos:         []string{"h3", "h3-29"},
		 InsecureSkipVerify: true,
	 }

	 _, err := p.dialer.DialAddr(ctx, p.target, tlsConfig, nil)
	 if err != nil {
		 data["supported"] = false
		 data["error"] = err.Error()
	 } else {
		 data["supported"] = true
	 }

	 evidence := &types.Evidence{
		 ID:        fmt.Sprintf("%s-%d", probeName, time.Now().UnixNano()),
		 ProbeType: probeName,
		 Timestamp: time.Now(),
		 Data:      data,
	 }

	 return evidence, nil
 }
