package multidns

import (
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// nameOfLen returns a unique name of exactly n characters (no trailing dot).
func nameOfLen(t *testing.T, i, n int) string {
	t.Helper()
	tail := ".test"
	head := strings.Repeat("x", 4) + string(rune('a'+i%26)) + string(rune('a'+i/26%26))
	body := n - len(head) - len(tail)
	var b strings.Builder
	b.WriteString(head)
	for body > 0 {
		k := min(body-1, 63)
		if k <= 0 {
			b.WriteString("y") // keeps the length exact
			body--
			continue
		}
		b.WriteString(".")
		b.WriteString(strings.Repeat("z", k))
		body -= k + 1
	}
	b.WriteString(tail)
	if b.Len() != n {
		t.Fatalf("name length %d, want %d", b.Len(), n)
	}
	return b.String()
}

func TestQnameLen(t *testing.T) {
	for _, n := range []int{20, 60, 97, 101, 120, 200} {
		name := nameOfLen(t, n, n)
		if got := qnameLen(wireQuery(t, 1, name)); got != n {
			t.Fatalf("qnameLen(%d chars) = %d", n, got)
		}
	}
	if qnameLen([]byte{1, 2, 3}) != 0 {
		t.Fatal("short packet")
	}
}

// One resolver of two drops names longer than 97 characters (the network in
// front of it does), the other answers everything. The relay learns the
// first resolver's limit and sends long names to the other one, so they are
// no longer delayed by a lost attempt; the losses do not lower its rate cap,
// so it keeps carrying short names.
func TestRelayLearnsPerResolverNameLimit(t *testing.T) {
	slow, limit, shortOnCut := runNameLimit(t, false)
	if slow > 0 {
		t.Fatalf("%d of the last long names still lost an attempt", slow)
	}
	if limit < 60 || limit > 100 {
		t.Fatalf("learned limit %d, want 60..100 (below the lost 101, not below the answered 60)", limit)
	}
	if shortOnCut < 10 {
		t.Fatalf("the resolver that drops long names carried only %d of the last 20 short names", shortOnCut)
	}
	// without learning, its long-name losses count as silent rate limiting:
	// its rate cap falls and it carries no short names either
	if _, _, c := runNameLimit(t, true); c >= 10 {
		t.Fatalf("control: %d short names on the cut resolver without learning", c)
	}
}

func runNameLimit(t *testing.T, disable bool) (slow, limit, shortOnCut int) {
	answer := func(q *dns.Msg) *dns.Msg { return reply(q, "1.2.3.4") }
	cut := startUDPUpstream(t, func(q *dns.Msg) *dns.Msg {
		if len(strings.TrimSuffix(q.Question[0].Name, ".")) > 97 {
			return nil
		}
		return answer(q)
	})
	ok := startUDPUpstream(t, answer)
	m := New(Options{LoadBalance: LBWeighted, DisableHedging: true, DisableNameLearning: disable})
	defer m.Close()
	if _, err := m.AddResolverURL(cut.Address()); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddResolverURL(ok.Address()); err != nil {
		t.Fatal(err)
	}
	const rounds = 40
	for i := 0; i < rounds; i++ {
		before := cut.callsCount()
		if resp := submitWait(t, m, uint16(2*i), nameOfLen(t, 2*i, 60), 3*time.Second); resp == nil || resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("short name %d: %v", i, resp)
		}
		if i >= rounds/2 && cut.callsCount() > before {
			shortOnCut++
		}
		start := time.Now()
		if resp := submitWait(t, m, uint16(2*i+1), nameOfLen(t, 2*i+1, 101), 5*time.Second); resp == nil || resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("long name %d: %v", i, resp)
		}
		if i >= rounds/2 && time.Since(start) > 150*time.Millisecond {
			slow++
		}
	}
	for _, rs := range m.pool.snapshot() {
		if rs.cfg.Address == cut.Address() {
			limit = int(rs.names.limit.Load())
		}
	}
	return slow, limit, shortOnCut
}

func TestNameLimitRules(t *testing.T) {
	var l nameLimit
	for i := 0; i < 10; i++ {
		l.lost(101) // nothing answered yet: no cut
	}
	if l.limit.Load() != 0 {
		t.Fatalf("cut before any answer: %d", l.limit.Load())
	}
	l.answered(60)
	for i := 0; i < nameCutAfter-1; i++ {
		l.lost(101)
	}
	if l.limit.Load() != 0 {
		t.Fatal("cut too early")
	}
	l.lost(75) // a shorter name lost by chance in the run
	if got := l.limit.Load(); got != 100 {
		t.Fatalf("limit %d, want 100 (below the longest lost name)", got)
	}
	if l.passes(101) || !l.passes(100) {
		t.Fatal("passes")
	}
	l.lost(80) // shorter than the limit, longer than ok: counted
	l.lost(80)
	l.lost(80)
	l.lost(80)
	if got := l.limit.Load(); got != 79 {
		t.Fatalf("limit %d, want 79", got)
	}
	l.answered(70)
	for i := 0; i < 8; i++ {
		l.lost(71)
	}
	if got := l.limit.Load(); got != 70 {
		t.Fatalf("limit %d, want 70 (never below an answered length)", got)
	}
	l.answered(101) // the limit went away
	if l.limit.Load() != 0 || !l.passes(200) {
		t.Fatalf("limit not lifted: %d", l.limit.Load())
	}
}
