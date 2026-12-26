package multidns

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/miekg/dns"
)

// upstream is the internal interface every resolver transport implements.
type upstream interface {
	Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error)
	Close() error
}

func newUpstream(cfg ResolverConfig) (upstream, error) {
	if cfg.Address == "" {
		return nil, errors.New("multidns: resolver address is required")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	switch cfg.Protocol {
	case ProtoUDP:
		return &datagramUpstream{addr: cfg.Address, dial: cfg.Dialer, timeout: timeout}, nil
	case ProtoTCP:
		return newStreamPool(&streamUpstream{addr: cfg.Address, dial: cfg.Dialer, timeout: timeout}), nil
	case ProtoDoT:
		tlsCfg := cfg.TLSConfig
		if tlsCfg == nil {
			tlsCfg = &tls.Config{}
		}
		host, _, err := net.SplitHostPort(cfg.Address)
		if err == nil && tlsCfg.ServerName == "" {
			c := tlsCfg.Clone()
			c.ServerName = host
			tlsCfg = c
		}
		return newStreamPool(&streamUpstream{addr: cfg.Address, dial: cfg.Dialer, tlsConfig: tlsCfg, tlsClient: cfg.TLSClient, timeout: timeout}), nil
	case ProtoDoH:
		return newDoHUpstream(cfg, timeout)
	default:
		return nil, fmt.Errorf("multidns: unsupported protocol %q", cfg.Protocol)
	}
}

// datagramUpstream asks over UDP, from a socket of its own for each question.
// The relay does not use it: it has long-lived sockets (dgram).
type datagramUpstream struct {
	addr    string
	dial    DialFunc
	timeout time.Duration
}

func (u *datagramUpstream) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	client := &dns.Client{Net: "udp", Timeout: u.timeout}
	if u.dial == nil {
		resp, _, err := client.ExchangeContext(ctx, q, u.addr)
		return resp, err
	}
	raw, err := u.dial(ctx, "udp", u.addr)
	if err != nil {
		return nil, err
	}
	conn := &dns.Conn{Conn: raw}
	defer conn.Close()
	// without the size the query announces, ReadMsg cuts an answer at 512 bytes
	if opt := q.IsEdns0(); opt != nil && opt.UDPSize() >= dns.MinMsgSize {
		conn.UDPSize = opt.UDPSize()
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	} else {
		_ = raw.SetDeadline(time.Now().Add(u.timeout))
	}
	if err := conn.WriteMsg(q); err != nil {
		return nil, err
	}
	return conn.ReadMsg()
}

func (u *datagramUpstream) Close() error { return nil }

// dohUpstream is an RFC 8484 DNS-over-HTTPS client.
type dohUpstream struct {
	endpoint *url.URL
	client   *http.Client
}

func newDoHUpstream(cfg ResolverConfig, timeout time.Duration) (*dohUpstream, error) {
	u, err := url.Parse(cfg.Address)
	if err != nil {
		return nil, fmt.Errorf("multidns: parse DoH endpoint: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("multidns: DoH endpoint must be http(s), got %q", u.Scheme)
	}
	tr := cfg.RoundTripper
	if tr == nil {
		dial := cfg.Dialer
		if dial == nil {
			dial = new(net.Dialer).DialContext
		}
		tr = &http.Transport{
			ForceAttemptHTTP2:   true,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: timeout,
			TLSClientConfig:     cfg.TLSConfig,
			DialContext:         dial,
		}
	}
	return &dohUpstream{
		endpoint: u,
		client:   &http.Client{Transport: tr, Timeout: timeout},
	}, nil
}

func (u *dohUpstream) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.endpoint.String(), bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		io.Copy(io.Discard, resp.Body)
		return nil, fmt.Errorf("doh: rate limited (status %d)", resp.StatusCode)
	}
	if resp.StatusCode >= 500 {
		io.Copy(io.Discard, resp.Body)
		return nil, fmt.Errorf("doh: server error (status %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body)
		return nil, fmt.Errorf("doh: unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, fmt.Errorf("doh: unpack response: %w", err)
	}
	return out, nil
}

func (u *dohUpstream) Close() error {
	u.client.CloseIdleConnections()
	return nil
}
