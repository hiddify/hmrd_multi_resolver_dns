package multidns

import (
	"sync"
	"time"
)

// How the relay picks among resolvers with capacity (LBAuto). A tunnel's stream is ordered, so one
// query on a slow or lossy resolver holds up everything after it: the queries go to the resolvers
// that are about as good as the best, in turns, and the others are left out. What is in flight does
// not count: a tunnel keeps a hundred polls at a resolver that is not loaded at all, and weighing
// them pushed a share of the queries to resolvers ten times slower.

const (
	// latencyWindow is how far back a resolver's fastest answer is looked for. The fastest, not the
	// mean: a poll the tunnel's server held for a second says nothing about the resolver.
	latencyWindow = 10 // seconds
	// samplesFirst is how many answers or refusals a resolver gives before it is one of the choice: it
	// may be many times slower than the rest. Until then it has at most one query more out than it
	// has answered.
	samplesFirst = 8
	// equalFactor and equalSlack: a resolver up to this much dearer than the cheapest is as good.
	equalFactor = 1.2
	equalSlack  = 5 * time.Millisecond
	// equalLoss is how much more a resolver may lose than the best.
	equalLoss = 0.02
)

// fastest keeps the lowest latency of each of the last latencyWindow seconds.
type fastest struct {
	mu   sync.Mutex
	at   [latencyWindow]int64
	low  [latencyWindow]time.Duration
	last time.Duration // the lowest of the last window that had any
}

func (f *fastest) add(now time.Time, latency time.Duration) {
	second := now.Unix()
	i := second % latencyWindow
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.at[i] != second || latency < f.low[i] {
		f.at[i], f.low[i] = second, latency
	}
}

// get is the fastest answer of the window, or of the last one that had any; 0 without an answer.
func (f *fastest) get(now time.Time) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	var low time.Duration
	for i, second := range f.at {
		if second > now.Unix()-latencyWindow && (low == 0 || f.low[i] < low) {
			low = f.low[i]
		}
	}
	if low == 0 {
		return f.last
	}
	f.last = low
	return low
}

// surelyLost is the share of its recent queries a resolver surely loses: a few samples neither shut a
// clean one out nor pass for proof.
func (rs *resolverState) surelyLost(now time.Time) float64 {
	sent, lost := rs.recentReqs.sumLast(now, 10), rs.recentLoss.sumLast(now, 10)
	if sent <= 0 || lost <= 1 {
		return 0
	}
	return float64(lost-1) / float64(sent+4)
}

func (rs *resolverState) sampled() bool {
	return rs.validCount.Load()+rs.rateLimitedCount.Load() >= samplesFirst
}

// choose returns the resolver of the next query among ready, nil when it is empty.
func choose(ready []*resolverState, now time.Time) *resolverState {
	var known []*resolverState
	for _, rs := range ready {
		if rs.sampled() {
			known = append(known, rs)
			// a resolver left out gets a query once in a while, in case it got better
			if last := rs.lastSend.Load(); now.Sub(time.Unix(0, last)) > exploreInterval {
				return rs
			}
		} else if rs.inflight.Load() <= rs.validCount.Load() {
			return rs
		}
	}
	if len(known) == 0 { // all of them new, and asked: the ones that answered, if any
		for _, rs := range ready {
			if rs.validCount.Load() > 0 {
				known = append(known, rs)
			}
		}
		if len(known) == 0 {
			known = ready
		}
	}
	var cheapest, leastLost float64
	costs, losses := make([]float64, len(known)), make([]float64, len(known))
	for i, rs := range known {
		losses[i] = rs.surelyLost(now)
		costs[i] = float64(max(rs.fast.get(now), time.Millisecond)) / (1 - min(losses[i], 0.9))
		if i == 0 || costs[i] < cheapest {
			cheapest = costs[i]
		}
		if i == 0 || losses[i] < leastLost {
			leastLost = losses[i]
		}
	}
	var best *resolverState
	better := func(i int) bool { // the one used the longest ago
		return best == nil || known[i].lastSend.Load() < best.lastSend.Load()
	}
	for i, rs := range known {
		if costs[i] <= cheapest*equalFactor+float64(equalSlack) && losses[i] <= leastLost+equalLoss && better(i) {
			best = rs
		}
	}
	if best == nil { // the cheapest loses more than another: take the cheapest all the same
		for i, rs := range known {
			if costs[i] == cheapest {
				best = rs
			}
		}
	}
	return best
}
