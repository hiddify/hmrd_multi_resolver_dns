package multidns

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// countingListener counts the connections a server accepts.
type countingListener struct {
	net.Listener
	accepted atomic.Int32
	mu       sync.Mutex
	conns    []net.Conn
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
		l.mu.Lock()
		l.conns = append(l.conns, conn)
		l.mu.Unlock()
	}
	return conn, err
}

// The questions to a TCP or DoT resolver go over a few kept connections, many at once, and one the
// resolver closed is replaced without losing a question.
func TestH_StreamResolverKeepsItsConnection(t *testing.T) {
	for _, protocol := range []Protocol{ProtoTCP, ProtoDoT} {
		t.Run(string(protocol), func(t *testing.T) {
			raw, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			listener := &countingListener{Listener: raw}
			served := net.Listener(listener)
			cfg := ResolverConfig{Protocol: protocol, Address: raw.Addr().String(), Timeout: 2 * time.Second}
			var handshakes atomic.Int32
			if protocol == ProtoDoT {
				cert, _ := generateSelfSignedCert(t)
				served = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}})
				cfg.TLSClient = func(ctx context.Context, conn net.Conn, config *tls.Config) (net.Conn, error) {
					handshakes.Add(1)
					config = config.Clone()
					config.InsecureSkipVerify = true
					client := tls.Client(conn, config)
					return client, client.HandshakeContext(ctx)
				}
			}
			server := &dns.Server{Listener: served, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				time.Sleep(time.Millisecond)
				_ = w.WriteMsg(txtAnswer(q))
			})}
			go server.ActivateAndServe()
			defer server.Shutdown()
			upstream, err := newUpstream(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()
			ask := func(name string) {
				q := new(dns.Msg)
				q.SetQuestion(name, dns.TypeTXT)
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				resp, err := upstream.Exchange(ctx, q)
				if err != nil {
					t.Error(err)
				} else if resp.Id != q.Id || resp.Question[0].Name != name || len(resp.Answer) != 1 {
					t.Errorf("%s got %v", name, resp)
				}
			}
			var wg sync.WaitGroup
			for i := range 100 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ask(string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".t.example.")
				}()
			}
			wg.Wait()
			opened := listener.accepted.Load()
			if opened > maxStreams {
				t.Fatalf("%d connections for 100 questions", opened)
			}
			for range 20 {
				ask("later.t.example.")
			}
			if n := listener.accepted.Load(); n != opened {
				t.Fatalf("%d connections, %d before the later questions", n, opened)
			}
			listener.mu.Lock()
			for _, conn := range listener.conns {
				_ = conn.Close()
			}
			listener.mu.Unlock()
			ask("again.t.example.")
			opened++
			if n := listener.accepted.Load(); n != opened {
				t.Fatalf("%d connections after all were closed, want %d", n, opened)
			}
			if protocol == ProtoDoT && handshakes.Load() != opened {
				t.Fatalf("%d handshakes", handshakes.Load())
			}
		})
	}
}
