package multidns

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func txtQuery(t *testing.T, name string) []byte {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeTXT)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func txtAnswer(q *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"data"}})
	return m
}

// A filter on the way answers part of the tunnel's queries with nothing, before the resolver does:
// the real answer reaches the tunnel.
func TestH_TunnelAnswersWaitPastInjectedOnes(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			q := new(dns.Msg)
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			forged := new(dns.Msg)
			forged.SetReply(q)
			for _, m := range []*dns.Msg{forged, txtAnswer(q)} {
				wire, _ := m.Pack()
				_, _ = conn.WriteTo(wire, addr)
				time.Sleep(20 * time.Millisecond)
			}
		}
	}()
	m := New(Options{TunnelAnswers: true})
	defer m.Close()
	if _, err := m.AddResolver(ResolverConfig{Protocol: ProtoUDP, Address: conn.LocalAddr().String()}); err != nil {
		t.Fatal(err)
	}
	answers := make(chan []byte, 1)
	if err := m.relay.Submit(txtQuery(t, "a.t.example."), func(b []byte) { answers <- b }); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-answers:
		m := new(dns.Msg)
		if err := m.Unpack(b); err != nil || len(m.Answer) != 1 {
			t.Fatalf("the injected answer was taken: %v %v", m, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no answer")
	}
}

// A resolver that starts to block the zone, answering with nothing, goes down and the queries go to
// the others.
func TestH_TunnelAnswersLeaveABlockingResolver(t *testing.T) {
	m := New(Options{TunnelAnswers: true, LoadBalance: LBAuto, DefaultResolverTimeout: 100 * time.Millisecond, AdaptiveTimeoutMin: 50 * time.Millisecond, RelayProbeInterval: time.Hour})
	defer m.Close()
	for i := range 2 {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			if i == 0 {
				reply := new(dns.Msg)
				reply.SetReply(q)
				_ = w.WriteMsg(reply)
				return
			}
			time.Sleep(10 * time.Millisecond) // the blocking one is faster
			_ = w.WriteMsg(txtAnswer(q))
		})}
		go server.ActivateAndServe()
		defer server.Shutdown()
		if _, err := m.AddResolver(ResolverConfig{Name: []string{"blocking", "good"}[i], Protocol: ProtoUDP, Address: conn.LocalAddr().String()}); err != nil {
			t.Fatal(err)
		}
	}
	good := 0
	for range 40 {
		answers := make(chan []byte, 1)
		if err := m.relay.Submit(txtQuery(t, "a.t.example."), func(b []byte) { answers <- b }); err != nil {
			t.Fatal(err)
		}
		reply := new(dns.Msg)
		if err := reply.Unpack(<-answers); err == nil && len(reply.Answer) == 1 {
			good++
		}
	}
	if good < 38 {
		t.Fatalf("%d of 40 queries got their answer", good)
	}
	for _, stat := range m.Stats() {
		if stat.Name == "blocking" && stat.ValidCount > 0 {
			t.Fatalf("empty answers counted as valid: %+v", stat)
		}
	}
}
