package multidns

import (
	"sync/atomic"
	"time"
)

// Name-length learning (relay only). Some resolvers, or the network in front
// of them, drop or refuse query names longer than some limit while shorter
// names pass; a DNS tunnel then sees its full data packets vanish while its
// short polls are answered. Each resolver keeps:
//
//   - nameOK: the longest query name it has answered;
//   - nameCap: when set, names longer than this are known to fail on it.
//
// After nameCutAfter queries in a row lost (timeout, REFUSED or SERVFAIL) with
// names longer than nameOK, while the resolver has answered a shorter name,
// nameCap is set just below the longest of those lost names (never below
// nameOK): a shorter name lost by chance in the run must not cap the resolver
// far below its real limit; a lower limit is found by the next run, since
// names under the cap that keep failing are counted again. pick then sends
// longer names to other resolvers. A capped resolver gets one longer name
// every nameRetestInterval anyway, and an answer to a name longer than nameCap
// lifts the cap, so a limit that goes away is noticed.
// When no resolver is known to pass a name, the name is sent as before.
//
// Lengths are of the name in presentation form, without the trailing dot.

const (
	nameCutAfter       = 4
	nameRetestInterval = 30 * time.Second
)

type nameLimit struct {
	ok         atomic.Int32 // longest name answered
	limit      atomic.Int32 // 0: no known limit; else names > limit fail
	fails      atomic.Int32 // lost in a row, names longer than ok
	longest    atomic.Int32 // longest name among those fails
	lastRetest atomic.Int64 // unix nanos of the last over-limit retest
}

// passes reports whether a name of length n is within the learned limit.
func (l *nameLimit) passes(n int) bool {
	lim := int(l.limit.Load())
	return lim == 0 || n <= lim
}

// unproven reports whether a name of length n is longer than every name the
// resolver has answered, while it has answered some: losing it may be the
// name limit, so it does not teach the rate cap.
func (l *nameLimit) unproven(n int) bool {
	ok := int(l.ok.Load())
	return n > 0 && ok > 0 && n > ok
}

// claimRetest takes the resolver's over-limit retest slot, if it is due.
func (l *nameLimit) claimRetest(now time.Time) bool {
	last := l.lastRetest.Load()
	if last != 0 && now.Sub(time.Unix(0, last)) < nameRetestInterval {
		return false
	}
	return l.lastRetest.CompareAndSwap(last, now.UnixNano())
}

// answered records an answer to a name of length n.
func (l *nameLimit) answered(n int) {
	if n <= 0 {
		return
	}
	for {
		ok := l.ok.Load()
		if int32(n) <= ok {
			break
		}
		if l.ok.CompareAndSwap(ok, int32(n)) {
			l.fails.Store(0)
			l.longest.Store(0)
			break
		}
	}
	for {
		lim := l.limit.Load()
		if lim == 0 || int32(n) <= lim {
			return
		}
		if l.limit.CompareAndSwap(lim, 0) {
			return
		}
	}
}

// lost records a query of name length n that got no usable answer.
func (l *nameLimit) lost(n int) {
	ok := int(l.ok.Load())
	if n <= 0 || n <= ok {
		return
	}
	for {
		s := l.longest.Load()
		if int32(n) <= s {
			break
		}
		if l.longest.CompareAndSwap(s, int32(n)) {
			break
		}
	}
	if l.fails.Add(1) < nameCutAfter || ok == 0 {
		return
	}
	cut := int(l.longest.Load()) - 1
	if lim := int(l.limit.Load()); lim != 0 && lim < cut {
		cut = lim
	}
	if cut < ok {
		cut = ok
	}
	l.limit.Store(int32(cut))
	l.lastRetest.Store(time.Now().UnixNano()) // first retest one interval later
	l.fails.Store(0)
	l.longest.Store(0)
}

// byNameLimit drops the resolvers known to lose a name of length n, except
// one whose retest is due. When that leaves none, all are kept: the name is
// sent as before.
func (r *relay) byNameLimit(eligible []*resolverState, n int, now time.Time) []*resolverState {
	if n <= 0 {
		return eligible
	}
	keep := make([]*resolverState, 0, len(eligible))
	var capped []*resolverState
	for _, rs := range eligible {
		if rs.names.passes(n) {
			keep = append(keep, rs)
		} else {
			capped = append(capped, rs)
		}
	}
	if len(capped) == 0 || len(keep) == 0 {
		return eligible
	}
	for _, rs := range capped {
		if rs.names.claimRetest(now) {
			return []*resolverState{rs}
		}
	}
	return keep
}

// NameLimit is the learned name length limit of a resolver: 0 when none is
// known, else the longest name length it is sent.
func (rs *resolverState) NameLimit() int { return int(rs.names.limit.Load()) }

// qnameLen returns the length of the first question name of a DNS message in
// presentation form (labels joined by dots, no trailing dot), or 0 when the
// message has no question or uses compression there.
func qnameLen(wire []byte) int {
	if len(wire) < 12 || wire[4] == 0 && wire[5] == 0 {
		return 0
	}
	off, n, labels := 12, 0, 0
	for off < len(wire) {
		l := int(wire[off])
		if l == 0 {
			if labels == 0 {
				return 0
			}
			return n + labels - 1
		}
		if l&0xC0 != 0 {
			return 0
		}
		n += l
		labels++
		off += 1 + l
	}
	return 0
}
