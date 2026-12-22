package multidns

import (
	"testing"
	"time"
)

// An answer that comes in while a new query is still being dispatched retries it from another
// goroutine, which adds to the resolvers it was sent to. Reading them for the probe of a down
// resolver raced with that. Run with -race.
func TestH_RelayTriedIsReadUnderLock(t *testing.T) {
	m := New(Options{})
	defer m.Close()
	for _, address := range []string{"127.0.0.1:1", "127.0.0.1:2"} {
		if _, err := m.AddResolver(ResolverConfig{Protocol: ProtoTCP, Address: address}); err != nil {
			t.Fatal(err)
		}
	}
	resolvers := m.pool.snapshot()
	now := time.Now()
	resolvers[1].setState(stateDown)
	resolvers[1].lastProbe.Store(now.UnixNano()) // no probe is due, only the check runs

	f := &flight{}
	done := make(chan struct{})
	go func() { // what send does for a retry
		defer close(done)
		for range 1000 {
			f.mu.Lock()
			f.tried = append(f.tried, resolvers[0])
			f.mu.Unlock()
		}
	}()
	for range 1000 {
		m.relay.probeDown(f, now)
		m.relay.hasEligible(f)
	}
	<-done
}
