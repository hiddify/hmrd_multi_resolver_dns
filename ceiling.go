package multidns

import (
	"sync"
	"time"
)

// ceilingWait is how long a query waits for a resolver below its ceiling: about
// what a tunnel's client waits for an answer.
const ceilingWait = 300 * time.Millisecond

// ceiling is a fixed rate, Options.MaxQPS, with a burst of a tenth of a second.
// A nil one is no limit.
type ceiling struct {
	mu     sync.Mutex
	rate   float64
	tokens float64
	last   time.Time
}

func newCeiling(qps int) *ceiling {
	c := &ceiling{rate: float64(qps)}
	c.tokens = c.burst()
	return c
}

func (c *ceiling) burst() float64 { return max(c.rate/10, 1) }

func (c *ceiling) refillLocked(now time.Time) {
	if !c.last.IsZero() {
		c.tokens = min(c.burst(), c.tokens+now.Sub(c.last).Seconds()*c.rate)
	}
	c.last = now
}

// available reports whether a query may go now.
func (c *ceiling) available(now time.Time) bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refillLocked(now)
	return c.tokens >= 1
}

// take counts a query. Two that saw the same token both go, and the next waits
// for both.
func (c *ceiling) take(now time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refillLocked(now)
	c.tokens--
}

// underCeiling are the resolvers below their ceiling.
func underCeiling(resolvers []*resolverState, now time.Time) []*resolverState {
	kept := resolvers[:0]
	for _, rs := range resolvers {
		if rs.ceiling.available(now) {
			kept = append(kept, rs)
		}
	}
	return kept
}
