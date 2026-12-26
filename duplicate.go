package multidns

import (
	"hash/maphash"
	"sync"
	"time"
)

// Duplicate sends a query more than once. A DNS tunnel's server answers each query it gets with the
// next packet it has, so a query sent twice fetches two packets, and the tunnel keeps more in flight
// than its client does. This is only worth it while the server has packets waiting: copyGain counts
// what the copies bring back and sends as many as carry data, none for a tunnel at rest.
//
// A copy is no attempt of its query: it is not retried, hedged or counted in MaxAttempts, and it goes
// out whether or not the query was answered meanwhile. Every answer is delivered, but one that is the
// same as another of its query: some resolvers ask the server once for equal queries, and their
// copies bring nothing.

const (
	// copyWindow is how many copies' outcomes a step of copyGain looks at.
	copyWindow = 32
	// copyProbeInterval and copyProbes: how often copies are tried while none are sent, and how many.
	copyProbeInterval = 2 * time.Second
	copyProbes        = 4
	// copyMinData is the least an answer is longer than its query to count as data.
	copyMinData = 100
	// the copies of one query go out a quarter of the resolver's round trip apart, at most this: the
	// client acknowledges answers that arrive apart with a query each, which keeps more in flight.
	copyMaxStagger = 100 * time.Millisecond
	// a shorter wait is not worth a timer
	copyMinStagger = 500 * time.Microsecond
)

// copyGain decides how many copies a query gets.
type copyGain struct {
	max int // copies at most

	mu        sync.Mutex
	level     int
	full      int // copies of this window that brought data
	seen      int
	largest   int // the most data an answer carried
	probes    int // copies left to try at level 0
	nextProbe time.Time
}

func newCopyGain(max int) *copyGain {
	return &copyGain{max: max, level: min(max, 1)}
}

// copies is how many copies the next query gets.
func (g *copyGain) copies(now time.Time) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.level > 0 {
		return g.level
	}
	if g.probes == 0 && !now.Before(g.nextProbe) {
		g.probes = copyProbes
		g.nextProbe = now.Add(copyProbeInterval)
		g.full, g.seen = 0, 0
	}
	if g.probes > 0 {
		g.probes--
		return 1
	}
	return 0
}

// answered notes the size of a query's first answer beyond the query itself.
func (g *copyGain) answered(data int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.largest = max(g.largest, data)
}

// copied notes a copy's outcome: the data it brought, 0 for a lost or refused one and for an answer
// already delivered.
func (g *copyGain) copied(data int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.largest = max(g.largest, data)
	g.seen++
	if data >= copyMinData && 2*data >= g.largest {
		g.full++
	}
	window := copyWindow
	if g.level == 0 {
		window = copyProbes
	}
	if g.seen < window {
		return
	}
	switch {
	case 3*g.full > 2*g.seen:
		g.level = min(g.level+1, g.max)
	case 2*g.full <= g.seen:
		g.level = max(g.level-1, 0)
	}
	g.full, g.seen = 0, 0
}

var answerSeed = maphash.MakeSeed()

// answerHash names an answer whatever its ID.
func answerHash(resp []byte) uint64 {
	return maphash.Bytes(answerSeed, resp[2:])
}

// sendCopies sends f's copies, spaced by a share of the round trip of first, which has the query.
func (r *relay) sendCopies(f *flight, first *resolverState, now time.Time) {
	if r.gain == nil {
		return
	}
	stagger := min(first.latencyEWMA()/4, copyMaxStagger)
	for i := range r.gain.copies(now) {
		wait := time.Duration(i+1) * stagger
		if wait < copyMinStagger {
			r.sendCopy(f, now)
			continue
		}
		time.AfterFunc(wait, func() { r.sendCopy(f, time.Now()) })
	}
}

// sendCopy sends one copy of f to the resolver whose answer comes back soonest and surest, which may
// be the one f went to. A resolver with a rate cap gets none: its quota is for new queries.
func (r *relay) sendCopy(f *flight, now time.Time) {
	if r.ctx.Err() != nil {
		return
	}
	var free []*resolverState
	for _, rs := range r.m.pool.snapshot() {
		if rs.currentState() == stateHealthy && rs.bucket.cap() <= 0 && rs.ceiling.available(now) {
			free = append(free, rs)
		}
	}
	if len(free) == 0 {
		return
	}
	free = r.byNameLimit(free, f.nameLen, now)
	unmeasured := bestLatency(free)
	best, bestCost := free[0], free[0].cost(unmeasured)
	for _, rs := range free[1:] {
		if c := rs.cost(unmeasured); c < bestCost {
			best, bestCost = rs, c
		}
	}
	f.mu.Lock()
	if f.failed { // its client was told so and has moved on
		f.mu.Unlock()
		return
	}
	f.copies++
	f.mu.Unlock()
	r.transmit(&attempt{flight: f, rs: best, copy: true}, now)
}

// completeCopied is complete for a relay that sends copies: a was answered, or lost, and every
// answer that is new is delivered. It reports whether that settled it: false for a failed attempt of
// f that is no copy, which may be tried again.
func (r *relay) completeCopied(a *attempt, resp []byte, ok bool) bool {
	f := a.flight
	var hash uint64
	if ok {
		hash = answerHash(resp)
	}
	f.mu.Lock()
	if a.copy {
		f.copies--
	} else {
		f.outstanding--
	}
	fresh := ok
	for _, h := range f.answers {
		fresh = fresh && h != hash
	}
	if fresh {
		f.answers = append(f.answers, hash)
	}
	deliver := fresh && !f.failed
	answered := f.done
	f.done = f.done || ok
	last := a.copy && !f.done && !f.queued && f.outstanding == 0 && f.copies == 0
	data := 0
	if fresh {
		data = len(resp) - len(f.wire)
	}
	// A copy that overtakes its query brought nothing if the query's own answer is then the same one,
	// so it is judged when that comes: by what the later of the two brought, or, with the query
	// lost, by what the copy did.
	overtook := a.copy && fresh && len(f.answers) == 1 && f.outstanding > 0
	settles, early := !a.copy && f.overtaken, f.early
	if overtook {
		f.overtaken, f.early = true, data
	} else if settles {
		f.overtaken = false
	}
	f.mu.Unlock()

	switch {
	case overtook:
	case settles && ok:
		r.gain.answered(early)
		r.gain.copied(data)
	case settles:
		r.gain.copied(early)
	case a.copy:
		r.gain.copied(data)
	case fresh:
		r.gain.answered(data)
	}
	if deliver {
		r.deliver(f, resp)
	}
	if last {
		r.fail(f) // the query failed before, and waited for its copies
	}
	return a.copy || ok || answered
}
