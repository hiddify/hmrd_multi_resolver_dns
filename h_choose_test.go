package multidns

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The queries of a tunnel with many polls out go to the fast resolvers, in equal shares, and not to
// the slow one, also while the server holds polls, which makes every resolver look slow.
func TestH_ChooseKeepsToTheFastResolvers(t *testing.T) {
	m := New(Options{LoadBalance: LBAuto, TunnelAnswers: true, DisableAdaptiveTimeout: true})
	defer m.Close()
	delays := []time.Duration{10 * time.Millisecond, 11 * time.Millisecond, 120 * time.Millisecond}
	counts := make([]atomic.Int64, len(delays))
	for i, delay := range delays {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			n := counts[i].Add(1)
			held := time.Duration(0)
			if n%2 == 0 {
				held = 300 * time.Millisecond
			}
			time.Sleep(delay + held)
			_ = w.WriteMsg(txtAnswer(q))
		})}
		go server.ActivateAndServe()
		defer server.Shutdown()
		if _, err := m.AddResolver(ResolverConfig{Protocol: ProtoUDP, Address: conn.LocalAddr().String()}); err != nil {
			t.Fatal(err)
		}
	}
	query := txtQuery(t, "a.t.example.")
	for range 1000 {
		if err := m.relay.Submit(query, func([]byte) {}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	fast, equal, slow := counts[0].Load(), counts[1].Load(), counts[2].Load()
	if slow > 60 || fast < 350 || equal < 350 {
		t.Fatalf("shares %d, %d and %d of 1000 for resolvers 10, 11 and 120 ms away", fast, equal, slow)
	}
}
