package multidns

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A resolver gets at most MaxQPS queries a second, however many the tunnel has; what is over it goes
// to another resolver, or waits a little.
func TestH_MaxQPS(t *testing.T) {
	for _, resolvers := range []int{1, 2} {
		m := New(Options{MaxQPS: 100, LoadBalance: LBAuto, Duplicate: 3, TunnelAnswers: true})
		defer m.Close()
		counts := make([]atomic.Int64, resolvers)
		for i := range resolvers {
			conn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				counts[i].Add(1)
				_ = w.WriteMsg(txtAnswer(q))
			})}
			go server.ActivateAndServe()
			defer server.Shutdown()
			if _, err := m.AddResolver(ResolverConfig{Protocol: ProtoUDP, Address: conn.LocalAddr().String()}); err != nil {
				t.Fatal(err)
			}
		}
		query := txtQuery(t, "a.t.example.")
		var delivered atomic.Int64
		start := time.Now()
		for time.Since(start) < 2*time.Second {
			if err := m.relay.Submit(query, func([]byte) { delivered.Add(1) }); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Millisecond)
		}
		time.Sleep(ceilingWait + 100*time.Millisecond)
		if delivered.Load() < 500 {
			t.Errorf("%d resolvers: only %d queries were ended", resolvers, delivered.Load())
		}
		for i := range counts {
			if n := counts[i].Load(); n < 150 || n > 270 {
				t.Errorf("%d resolvers: resolver %d got %d queries in 2.4 seconds, want about 200 to 250", resolvers, i, n)
			}
		}
	}
}
