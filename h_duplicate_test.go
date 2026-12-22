package multidns

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// tunnelServer answers each query with a packet of its own, as a DNS tunnel's server does.
type tunnelServer struct {
	addr   string
	got    atomic.Int64
	size   atomic.Int64 // bytes of data in an answer; 0: nothing to send
	same   atomic.Bool  // equal queries get the same answer, as from a resolver that merges them
	lose   atomic.Bool  // every second query is not answered
	refuse atomic.Bool
}

func startTunnel(t *testing.T, size int64) *tunnelServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &tunnelServer{addr: pc.LocalAddr().String()}
	s.size.Store(size)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		n := s.got.Add(1)
		if s.lose.Load() && n%2 == 1 {
			return
		}
		m := new(dns.Msg)
		if s.refuse.Load() {
			m.SetRcode(q, dns.RcodeRefused)
			_ = w.WriteMsg(m)
			return
		}
		m.SetReply(q)
		data := make([]byte, s.size.Load()/2)
		if !s.same.Load() {
			_, _ = rand.Read(data)
		}
		txt := &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}}
		for text := hex.EncodeToString(data); text != ""; {
			k := min(len(text), 200)
			txt.Txt = append(txt.Txt, text[:k])
			text = text[k:]
		}
		if len(txt.Txt) > 0 {
			m.Answer = []dns.RR{txt}
		}
		_ = w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return s
}

func duplicating(t *testing.T, duplicate int, servers ...*tunnelServer) *Manager {
	t.Helper()
	m := New(Options{LoadBalance: LBAuto, Duplicate: duplicate})
	t.Cleanup(func() { m.Close() })
	for _, s := range servers {
		if _, err := m.AddResolverURL(s.addr); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

// queries sends n queries one after another and returns the answers by code, once they stopped coming.
func queries(t *testing.T, m *Manager, n int) (ok, failed int64) {
	t.Helper()
	var good, bad atomic.Int64
	for i := range n {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(hex.EncodeToString([]byte{byte(i >> 8), byte(i)})+".t.test"), dns.TypeTXT)
		wire, _ := q.Pack()
		if err := m.relay.Submit(wire, func(resp []byte) {
			if resp[3]&0x0F == dns.RcodeSuccess {
				good.Add(1)
			} else {
				bad.Add(1)
			}
		}); err != nil {
			t.Error(err)
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(700 * time.Millisecond)
	return good.Load(), bad.Load()
}

// While the server has data each copy brings a packet, so every query is sent as often as allowed,
// and every answer is delivered.
func TestDuplicateBringsData(t *testing.T) {
	s := startTunnel(t, 600)
	m := duplicating(t, 3, s)
	queries(t, m, 200) // the copies grow with what they bring
	before := s.got.Load()
	ok, failed := queries(t, m, 200)
	sent := s.got.Load() - before
	if sent < 590 || ok != sent || failed != 0 {
		t.Fatalf("200 queries: %d sent, %d answers delivered, %d failed; want 600, all delivered", sent, ok, failed)
	}
}

// A tunnel at rest, and a resolver that answers equal queries alike, get no copies but a few probes.
func TestDuplicateStopsWithoutGain(t *testing.T) {
	idle := startTunnel(t, 0)
	merging := startTunnel(t, 600)
	merging.same.Store(true)
	for name, s := range map[string]*tunnelServer{"idle": idle, "merging": merging} {
		m := duplicating(t, 3, s)
		queries(t, m, 200)
		before := s.got.Load()
		ok, failed := queries(t, m, 200)
		if sent := s.got.Load() - before; sent > 220 {
			t.Errorf("%s: 200 queries were sent %d times", name, sent)
		}
		if ok != 200 || failed != 0 {
			t.Errorf("%s: %d answers delivered, %d failed; want one for each query", name, ok, failed)
		}
	}
}

// Copies start again soon after the server has data again.
func TestDuplicateStartsAgain(t *testing.T) {
	s := startTunnel(t, 0)
	m := duplicating(t, 3, s)
	queries(t, m, 100)
	s.size.Store(600)
	time.Sleep(copyProbeInterval)
	queries(t, m, 200)
	before := s.got.Load()
	queries(t, m, 100)
	if sent := s.got.Load() - before; sent < 280 {
		t.Fatalf("100 queries were sent %d times, want about 300: %+v, copies %d", sent, m.Stats()[0], m.relay.gain.copies(time.Now()))
	}
}

// A resolver with a rate cap keeps its quota for new queries, and a refusal of everything is told to
// the client once.
func TestDuplicateSparesCappedResolver(t *testing.T) {
	s := startTunnel(t, 600)
	m := duplicating(t, 3, s)
	m.pool.snapshot()[0].bucket.setCap(60000)
	if queries(t, m, 100); s.got.Load() != 100 {
		t.Fatalf("100 queries were sent %d times to a capped resolver", s.got.Load())
	}
	s.refuse.Store(true)
	if ok, failed := queries(t, m, 20); ok != 0 || failed != 20 {
		t.Fatalf("20 refused queries: %d answered, %d failed", ok, failed)
	}
}

// A lost query is answered by its copy, without a failure besides.
func TestDuplicateCoversLoss(t *testing.T) {
	s := startTunnel(t, 600)
	m := duplicating(t, 2, s)
	queries(t, m, 100)
	s.lose.Store(true)
	ok, failed := queries(t, m, 30)
	if failed != 0 || ok < 28 {
		t.Fatalf("30 queries, every second packet lost: %d answered, %d failed", ok, failed)
	}
}

// Without Duplicate nothing changes: one answer for each query.
func TestNoDuplicateByDefault(t *testing.T) {
	s := startTunnel(t, 600)
	m := duplicating(t, 0, s)
	if ok, _ := queries(t, m, 50); ok != 50 || s.got.Load() != 50 {
		t.Fatalf("50 queries: %d sent, %d answers", s.got.Load(), ok)
	}
}
