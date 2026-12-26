package flow

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mistgate/mistgate-bypass/dpi"
	"github.com/mistgate/mistgate-bypass/sets"
)

// A Target is what one check is about: a part of a service of the set, or one of the user's own sites.
type Target struct {
	Service, Part string // a part of a service (kind tls)
	Site          string // or an own site: https://<site>/ is fetched
}

// Outcomes of a check. Codes, for the window and for counting; they carry no name or address.
const (
	OutSelf          = "self"           // the ordinary connection opened it, twice
	OutBypass        = "bypass"         // a strategy opened it, three times of three
	OutAddressClosed = "address_closed" // no connection could be made, at both attempts
	OutAllowlist     = "allowlist"      // every target closed, the country's control opens, the foreign ones do not
	OutExhausted     = "exhausted"      // connected, and nothing of the quick list was answered
	OutStalls        = "stalls"         // the page begins and freezes, at both attempts, and nothing of the quick list helps
	OutNoAddress     = "no_address"     // the name did not resolve
)

// Found is the result for one target.
type Found struct {
	Target
	Outcome  string
	Strategy int // OutBypass: the strategy; OutSelf: 1; else 0
	At       time.Time
	Short    bool // only the start of the page was asked for: what opens may still freeze, and OutExhausted may be a page that did
}

// Probe is what Check needs from the caller.
type Probe struct {
	Resolve  func(ctx context.Context, host string) ([]netip.Addr, error)
	Dial     func(ctx context.Context, to netip.AddrPort) (*net.TCPConn, error) // bound to the right interface
	Roots    *x509.CertPool                                                     // nil: the system's
	Progress func(Found)                                                        // after each target, one call at a time, must not block
	Port     int                                                                // 0: 443 (tests)
	Try      time.Duration                                                      // 0: 4 s for one fetch (dial, handshake, answer)
	Budget   time.Duration                                                      // 0: 90 s for the whole check; targets not done by then are left out

	Short bool // only short looks: the line is paid for by what it carries

	quiet, body time.Duration // 0: bodyQuiet and bodyTime (tests)
	traffic     int64         // 0: checkTraffic (tests)
}

const (
	checkConns   = 4 // connections open at once in one Check (plan 4.4)
	checkWorkers = 2 // targets in work at once: with more, a short Budget would leave all of them half done
	checkBatch   = 3 // strategies tried at once
	checkSure    = 2 // confirmations of the strategy that opened it first

	// checkTraffic is what one Check may receive while it reads pages up to bodyProbe. Then it only looks at their start
	// (bodyShort): a handshake and a TLS record, some 20 KB for each connection, not counted here. A quarter is kept
	// for the pages that freeze. What has begun is not cut, and that can be a batch of strategies with its confirmations
	// for each of checkWorkers, so more comes than this: all together about 2 MB for a check of 24 targets,
	// and by estimate a little over 3 MB on a network where many of them need a strategy.
	checkTraffic = 1 << 20
)

// lineChecks are pages that say whether the line carries a large answer at all, asked in turn before a target is said
// to stall. The controls of the set do not do for that: some of them answer with a redirect or a page of 4 KB. Each of
// these is a public reference page with no login, well over bodyProbe (sizes of 2026-12-26), and the three stand at
// different hosts, so that a network that closes one of them, or stalls everything at one host, leaves the others.
var lineChecks = []string{
	"https://www.wikipedia.org/",                           // 119 KB, Wikimedia's own network
	"https://publicsuffix.org/list/public_suffix_list.dat", // 347 KB, Google Cloud
	"https://curl.se/changes.html",                         // over 390 KB, Fastly
}

// Check runs the quick tier (plan 4.4) for targets on the network memory is on now, and returns what it found, in
// the order of targets; a target it did not finish (ctx, Budget) is left out, and so is one the set does not know,
// whose part is not an ordinary TLS part or has no address to check. What it finds is kept in Memory as a hint for the
// ladder, unless a real connection has written the part or site after the check began (see Memory.learn for the one
// exception). Probe.Resolve and Probe.Dial
// are required: without them Check does nothing.
//
// Two targets are in work at a time, in the order of targets, service parts before own sites, so that a Budget that is
// too short gives results for the first and none half done; the connections of all together are at most four. A target
// goes through: the name resolves (else OutNoAddress); the ordinary connection twice at once (both open: OutSelf, both
// cannot connect: OutAddressClosed); the strategies of the set for the part, three at a time, where the lowest one that
// opened it is tried twice more (OutBypass if both open, else the next three); the end of the list is OutExhausted,
// or OutStalls when both ordinary connections began to bring the page and froze.
//
// A page is open when 64 KiB of it have come, or the whole of a shorter one. OutStalls is only said on a line that is
// known to carry a large answer: another target that opens as it is, or one of a few well-known pages
// (lineChecks, asked as they are), has brought its 64 KiB. Without that the target is left out. Targets that freeze are
// worked on after all the others, so that a Budget they use up leaves out only them.
// A target whose page is short opens on a path that stalls: nothing here can tell.
//
// All that costs traffic, so there is a limit on it (checkTraffic). The targets after it, and all of them with
// Probe.Short, get a short look: a page is open when its start has come, Found.Short says so, and OutStalls is not said.
// A target that has frozen is left out when the limit comes before a strategy has opened it: a short look at the
// strategies would call the first one good.
//
// When every target is OutAddressClosed, and the set has a control site for the country and others for the rest of the
// world, they are fetched: if the country's opens and no other connects, the network allows only what is listed and
// every target is OutAllowlist.
//
// It makes real connections to the names of the targets with a ClientHello cut as the strategies say: it is for a
// person who has asked for it, and for a network that is new. Progress hears of the targets that closed after all
// the others have ended, frozen or run out of Budget, because a closed target is not known to be closed or allowed-only before that.
func (f *Flows) Check(ctx context.Context, targets []Target, p Probe) []Found {
	if p.Resolve == nil || p.Dial == nil {
		return nil
	}
	nm, since := f.mem.begin()
	if nm == nil {
		return nil
	}
	set, country := f.set(), f.country()
	jobs := makeJobs(set, country, targets)
	if len(jobs) == 0 {
		return nil
	}
	if p.Budget <= 0 {
		p.Budget = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, p.Budget)
	defer cancel()
	c := &checker{ctx: ctx, p: p, set: set, country: country, fetcher: fetcher{
		f: f, dial: p.Dial, roots: p.Roots, port: 443, try: p.Try, quiet: p.quiet, body: p.body, sem: make(chan struct{}, checkConns)}}
	if p.Port > 0 {
		c.port = uint16(p.Port)
	}
	if c.limit = p.traffic; c.limit <= 0 {
		c.limit = checkTraffic
	}
	if c.try <= 0 {
		c.try = 4 * time.Second
	}
	if c.quiet <= 0 {
		c.quiet = bodyQuiet
	}
	if c.body <= 0 {
		c.body = bodyTime
	}

	var pmu sync.Mutex
	report := func(fd Found) {
		if p.Progress != nil {
			pmu.Lock()
			defer pmu.Unlock()
			p.Progress(fd)
		}
	}
	res := make([]Found, len(targets))
	done := make([]bool, len(targets))
	froze := make([][]netip.Addr, len(jobs))            // of a job whose page froze: where it was asked for
	work := func(n int, do func(i int) (Found, bool)) { // n jobs, checkWorkers at a time, in order
		var wg sync.WaitGroup
		todo := make(chan int)
		for range checkWorkers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range todo {
					fd, ok := do(i)
					if !ok {
						continue
					}
					j := jobs[i]
					res[j.i], done[j.i] = fd, true
					switch fd.Outcome {
					case OutAddressClosed:
						continue // reported below
					case OutSelf, OutBypass:
						if ctx.Err() == nil {
							f.mem.learn(nm, j.mt, fd.Strategy, since, froze[i] != nil, fd.Short)
						}
					}
					report(fd)
				}
			}()
		}
	feed:
		for i := range n {
			select {
			case todo <- i:
			case <-ctx.Done():
				break feed
			}
		}
		close(todo)
		wg.Wait()
	}
	// A frozen page takes the longest to work on, some 6 s for each strategy, and what it means depends on the others:
	// such targets wait until all the rest are done.
	work(len(jobs), func(i int) (Found, bool) {
		fd, ok, addrs := c.run(jobs[i])
		froze[i] = addrs
		return fd, ok
	})
	closed, settled := 0, false
	for i, j := range jobs {
		if done[j.i] && res[j.i].Outcome == OutAddressClosed {
			closed++
		} else if done[j.i] || froze[i] != nil {
			settled = true
		}
	}
	// One target with another result is enough: the network is not said to allow only what is listed then. The closed
	// ones are settled, and a Budget that the others use up does not take that away.
	if settled {
		for _, r := range res {
			if r.Outcome == OutAddressClosed {
				report(r)
			}
		}
	}
	c.limit = max(c.limit, c.got.Load()+c.limit/4) // the others may have gone over their part of it
	if slices.ContainsFunc(froze, func(a []netip.Addr) bool { return a != nil }) && c.lineCarries() {
		work(len(jobs), func(i int) (Found, bool) {
			if froze[i] == nil {
				return Found{}, false
			}
			return c.climb(jobs[i], froze[i], OutStalls)
		})
	}

	if closed == len(jobs) && ctx.Err() == nil && c.allowlist() {
		for _, j := range jobs {
			res[j.i].Outcome = OutAllowlist
		}
	}
	var out []Found
	for i := range targets {
		if !done[i] {
			continue
		}
		if o := res[i].Outcome; !settled && (o == OutAddressClosed || o == OutAllowlist) {
			if ctx.Err() != nil {
				continue // not known to be closed or allowed-only: the check was cut short
			}
			report(res[i]) // held back above
		}
		out = append(out, res[i])
	}
	return out
}

// job is a target made ready: where it is fetched from, what memory knows it as, what to try.
type job struct {
	i          int // place in targets
	t          Target
	mt         target
	host, path string
	cands      []dpi.Strategy // shared with the set: read only
}

func makeJobs(set *sets.Set, country string, targets []Target) []job {
	var out []job
	for i, t := range targets {
		j := job{i: i, t: t, path: "/"}
		if t.Site != "" {
			j.host = strings.ToLower(strings.TrimSuffix(t.Site, "."))
			j.mt = target{name: j.host, own: true}
			j.cands = set.Site(country)
			out = append(out, j)
			continue
		}
		for si := range set.Services {
			sv := &set.Services[si]
			if sv.ID != t.Service {
				continue
			}
			for pi := range sv.Parts {
				pt := &sv.Parts[pi]
				if pt.ID != t.Part || pt.Kind != sets.KindTLS || pt.Hidden || len(pt.Checks) == 0 {
					continue
				}
				// ponytail: only Checks[0] is fetched; the other addresses of a part are for the deep tier. Hidden parts
				// are not asked for: the ladder learns them.
				u, err := url.Parse(pt.Checks[0])
				if err != nil || u.Port() != "" { // the port of the probe is Probe.Port: one for all
					continue
				}
				j.host, j.path = strings.ToLower(u.Hostname()), u.RequestURI()
				j.mt = target{name: j.host, part: partKey{sv.ID, pt.ID}}
				j.cands = set.Candidates(country, sets.Match{Service: sv, Part: pt})
				out = append(out, j)
			}
		}
	}
	// Service parts first: when time is short, what the person has chosen is checked before the sites they added.
	slices.SortStableFunc(out, func(a, b job) int { return btoi(a.mt.own) - btoi(b.mt.own) })
	return out
}

// checker is the state of one Check.
type checker struct {
	fetcher
	ctx     context.Context
	p       Probe
	set     *sets.Set
	country string

	limit   int64       // of the traffic
	carries atomic.Bool // an ordinary connection of this check has brought bodyProbe bytes
}

// short says whether only the start of a page is to be read from now on; froze: of a target whose page froze.
func (c *checker) short(froze bool) bool {
	limit := c.limit
	if !froze {
		limit -= limit / 4
	}
	return c.p.Short || c.got.Load() >= limit
}

// lineCarries says whether the line is known to carry a large answer, and asks lineChecks if it is not.
func (c *checker) lineCarries() bool {
	for _, s := range lineChecks {
		if c.carries.Load() || c.ctx.Err() != nil || c.short(true) {
			break
		}
		u, err := url.Parse(s)
		if err != nil {
			continue
		}
		if addrs := c.resolve(u.Hostname()); len(addrs) > 0 && c.fetch(c.ctx, u.Hostname(), u.RequestURI(), addrs, plain(), false).full {
			c.carries.Store(true)
		}
	}
	return c.carries.Load()
}

// resolve gives the first two addresses of host, IPv4 first; none when it does not resolve.
func (c *checker) resolve(host string) []netip.Addr {
	all, err := c.p.Resolve(c.ctx, host)
	if err != nil {
		return nil // the error may hold the name or an address of the resolver
	}
	var v4, v6 []netip.Addr
	for _, a := range all {
		if a = a.Unmap(); a.Is4() {
			v4 = append(v4, a)
		} else if a.IsValid() {
			v6 = append(v6, a)
		}
	}
	return append(v4, v6...)[:min(2, len(v4)+len(v6))]
}

// found is a result for j; ok is false when the context has ended.
func (c *checker) found(j job, outcome string, strategy int) (fd Found, ok bool) {
	return Found{Target: j.t, Outcome: outcome, Strategy: strategy, At: c.f.mem.now()}, c.ctx.Err() == nil
}

// run is the quick tier for one target. ok is false when the context ended before it was settled, and when the page
// began and froze on both ordinary connections: then frozen is where it was asked for, and climb is to follow.
func (c *checker) run(j job) (fd Found, ok bool, frozen []netip.Addr) {
	addrs := c.resolve(j.host)
	if c.ctx.Err() != nil {
		return Found{}, false, nil
	}
	if len(addrs) == 0 {
		fd, ok = c.found(j, OutNoAddress, 0)
		return fd, ok, nil
	}

	var as [2]fetched // as it is
	short := c.short(false)
	var wg sync.WaitGroup
	for i := range as {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if as[i] = c.fetch(c.ctx, j.host, j.path, addrs, plain(), short); as[i].full {
				c.carries.Store(true)
			}
		}()
	}
	wg.Wait()
	switch {
	case c.ctx.Err() != nil:
		return Found{}, false, nil
	case as[0].opened && as[1].opened:
		fd, ok = c.found(j, OutSelf, 1)
		fd.Short = short
	case !as[0].connected && !as[1].connected:
		fd, ok = c.found(j, OutAddressClosed, 0)
	case as[0].stalled && as[1].stalled:
		return Found{}, false, addrs
	default:
		fd, ok = c.climb(j, addrs, OutExhausted)
	}
	return fd, ok, nil
}

// climb tries the strategies of the set for one target; nothing is the outcome when none of them opens it. For OutStalls
// a short look is no use: when the traffic is used up there is no result.
func (c *checker) climb(j job, addrs []netip.Addr, nothing string) (Found, bool) {
	var wg sync.WaitGroup
	short := nothing != OutStalls && c.short(false) // of the last batch; the set may have no strategy for the target
	for from := 0; from < len(j.cands) && c.ctx.Err() == nil; from += checkBatch {
		short = c.short(nothing == OutStalls)
		if short && nothing == OutStalls {
			return Found{}, false
		}
		batch := j.cands[from:min(from+checkBatch, len(j.cands))]
		wins := make([]bool, len(batch))
		for i, s := range batch {
			wg.Add(1)
			go func() {
				defer wg.Done()
				wins[i] = c.fetch(c.ctx, j.host, j.path, addrs, s, short).opened
			}()
		}
		wg.Wait()
		for i, s := range batch {
			if !wins[i] {
				continue
			}
			sure := true
			for k := 0; k < checkSure && sure; k++ {
				sure = c.fetch(c.ctx, j.host, j.path, addrs, s, short).opened
			}
			if sure {
				fd, ok := c.found(j, OutBypass, s.Num)
				fd.Short = short
				return fd, ok
			}
			break // only the first one that opened it is asked to prove it
		}
	}
	if c.ctx.Err() != nil {
		return Found{}, false
	}
	fd, ok := c.found(j, nothing, 0)
	fd.Short = short
	return fd, ok
}

// allowlist says whether the network lets through only what it lists: the controls of the country open, and no
// control of the rest of the world even connects. Asked only when every target has been found closed.
func (c *checker) allowlist() bool {
	local, far := c.set.Controls[c.country], c.set.Controls["*"]
	if c.country == "*" || len(local) == 0 || len(far) == 0 {
		return false
	}
	probe := func(urls []string) (opened, connected bool) {
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, s := range urls {
			wg.Add(1)
			go func() {
				defer wg.Done()
				u, err := url.Parse(s)
				if err != nil || u.Port() != "" {
					return
				}
				addrs := c.resolve(strings.ToLower(u.Hostname()))
				if len(addrs) == 0 {
					return
				}
				r := c.fetch(c.ctx, strings.ToLower(u.Hostname()), u.RequestURI(), addrs, plain(), true)
				mu.Lock()
				opened, connected = opened || r.opened, connected || r.connected
				mu.Unlock()
			}()
		}
		wg.Wait()
		return
	}
	var localOpen, farConnected bool
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); localOpen, _ = probe(local) }()
	go func() { defer wg.Done(); _, farConnected = probe(far) }()
	wg.Wait()
	return c.ctx.Err() == nil && localOpen && !farConnected
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
