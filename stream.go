package multidns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// streamIdle closes a TCP or DoT connection nothing was asked on for this long.
const streamIdle = 30 * time.Second

const (
	// maxStreams is how many connections a TCP or DoT resolver gets, and
	// streamShare how many questions wait on each before the next is opened. A
	// public resolver answers one connection from one machine, with a limit of
	// its own: through one connection 1.1.1.1 gave a tunnel a seventh of what
	// many gave.
	maxStreams  = 8
	streamShare = 8
)

// streamPool asks a resolver over up to maxStreams connections.
type streamPool struct {
	streams [maxStreams]streamUpstream
	waiting [maxStreams]atomic.Int32
}

func newStreamPool(like *streamUpstream) *streamPool {
	p := &streamPool{}
	for i := range p.streams {
		s := &p.streams[i]
		s.addr, s.dial, s.tlsConfig, s.tlsClient, s.timeout = like.addr, like.dial, like.tlsConfig, like.tlsClient, like.timeout
	}
	return p
}

func (p *streamPool) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	best := 0
	for i := range p.waiting { // the first with room, else the one with the fewest
		n := p.waiting[i].Load()
		if n < streamShare {
			best = i
			break
		}
		if n < p.waiting[best].Load() {
			best = i
		}
	}
	p.waiting[best].Add(1)
	defer p.waiting[best].Add(-1)
	return p.streams[best].Exchange(ctx, q)
}

func (p *streamPool) Close() error {
	for i := range p.streams {
		_ = p.streams[i].Close()
	}
	return nil
}

// streamUpstream asks over one long-lived TCP or TLS connection, any number of
// questions at once (RFC 7766 pipelining). A connection for each question costs
// a TLS handshake for each, which a tunnel with hundreds a second cannot pay.
type streamUpstream struct {
	addr      string
	dial      DialFunc
	tlsConfig *tls.Config // nil for TCP
	tlsClient TLSClientFunc
	timeout   time.Duration

	mu      sync.Mutex
	conn    *streamConn
	closed  bool
	dialing chan struct{} // closed when the dial under way ended
}

// streamConn is one connection with the questions waiting on it.
type streamConn struct {
	net.Conn
	writeMu sync.Mutex

	mu      sync.Mutex
	nextID  uint16
	waiting map[uint16]chan *dns.Msg // closed without a message when the connection fails
	err     error
}

func (u *streamUpstream) connect(ctx context.Context) (conn *streamConn, reused bool, err error) {
	for {
		u.mu.Lock()
		if u.closed {
			u.mu.Unlock()
			return nil, false, net.ErrClosed
		}
		if u.conn != nil {
			conn = u.conn
			u.mu.Unlock()
			return conn, true, nil
		}
		dialing := u.dialing
		if dialing == nil {
			dialing = make(chan struct{})
			u.dialing = dialing
			u.mu.Unlock()
			conn, err = u.open()
			u.mu.Lock()
			u.dialing = nil
			if err == nil && u.closed {
				_ = conn.Close()
				err = net.ErrClosed
			}
			if err == nil {
				u.conn = conn
			}
			u.mu.Unlock()
			close(dialing)
			return conn, false, err
		}
		u.mu.Unlock()
		select { // the others share the dial, or try their own when it failed
		case <-dialing:
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

// open dials with the upstream's own timeout: the connection outlives the
// question that needed it first.
func (u *streamUpstream) open() (*streamConn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), u.timeout)
	defer cancel()
	var raw net.Conn
	var err error
	if u.dial != nil {
		raw, err = u.dial(ctx, "tcp", u.addr)
	} else {
		raw, err = new(net.Dialer).DialContext(ctx, "tcp", u.addr)
	}
	if err != nil {
		return nil, err
	}
	if u.tlsConfig != nil {
		secured, err := clientTLS(ctx, raw, u.tlsConfig, u.tlsClient)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		raw = secured
	}
	conn := &streamConn{Conn: raw, waiting: make(map[uint16]chan *dns.Msg)}
	go func() {
		conn.fail(conn.read())
		u.mu.Lock()
		if u.conn == conn {
			u.conn = nil
		}
		u.mu.Unlock()
	}()
	return conn, nil
}

// clientTLS does the TLS handshake on raw, with client when it is set.
func clientTLS(ctx context.Context, raw net.Conn, config *tls.Config, client TLSClientFunc) (net.Conn, error) {
	if client != nil {
		return client(ctx, raw, config)
	}
	conn := tls.Client(raw, config)
	return conn, conn.HandshakeContext(ctx)
}

func (c *streamConn) read() error {
	var length [2]byte
	for {
		_ = c.SetReadDeadline(time.Now().Add(streamIdle))
		if _, err := io.ReadFull(c, length[:]); err != nil {
			return err
		}
		wire := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(c, wire); err != nil {
			return err
		}
		answer := new(dns.Msg)
		if answer.Unpack(wire) != nil {
			continue
		}
		c.mu.Lock()
		waiting := c.waiting[answer.Id]
		delete(c.waiting, answer.Id)
		c.mu.Unlock()
		if waiting != nil {
			waiting <- answer
		}
	}
}

func (c *streamConn) fail(err error) {
	_ = c.Close()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
	for id, waiting := range c.waiting {
		close(waiting)
		delete(c.waiting, id)
	}
}

func (c *streamConn) ask(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	answer := make(chan *dns.Msg, 1)
	c.mu.Lock()
	if c.err != nil {
		defer c.mu.Unlock()
		return nil, c.err
	}
	for c.waiting[c.nextID] != nil {
		c.nextID++
	}
	id := c.nextID
	c.nextID++
	c.waiting[id] = answer
	c.mu.Unlock()
	forget := func() {
		c.mu.Lock()
		delete(c.waiting, id)
		c.mu.Unlock()
	}

	asked := *q
	asked.Id = id
	wire, err := asked.Pack()
	if err != nil {
		forget()
		return nil, err
	}
	frame := append(binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(wire)), uint16(len(wire))), wire...)
	c.writeMu.Lock()
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetWriteDeadline(deadline)
	}
	_, err = c.Write(frame)
	c.writeMu.Unlock()
	if err != nil {
		_ = c.Close() // a frame may be half written: read ends and fails the others
		forget()
		return nil, err
	}
	select {
	case resp := <-answer:
		if resp == nil {
			return nil, errStreamClosed
		}
		resp.Id = q.Id
		return resp, nil
	case <-ctx.Done():
		forget()
		return nil, ctx.Err()
	}
}

var errStreamClosed = errors.New("multidns: the resolver closed the connection")

func (u *streamUpstream) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	for {
		conn, reused, err := u.connect(ctx)
		if err != nil {
			return nil, err
		}
		resp, err := conn.ask(ctx, q)
		// the resolver may have closed an idle connection just then: ask on a new one
		if err == nil || !reused || ctx.Err() != nil {
			return resp, err
		}
		u.mu.Lock()
		if u.conn == conn {
			u.conn = nil
		}
		u.mu.Unlock()
	}
}

func (u *streamUpstream) Close() error {
	u.mu.Lock()
	conn := u.conn
	u.conn, u.closed = nil, true
	u.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}
