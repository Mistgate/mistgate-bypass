package flow

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mistgate-bypass/dpi"
	"github.com/mistgate/mistgate-bypass/dpitest"
	"github.com/mistgate/mistgate-bypass/sets"
)

// Check is tested against dpitest in front of a TLS server whose certificate is for example.com and whose page is
// 4 KiB. Every name resolves to an address of 192.0.2.0/24 (a test address, never dialled): the Dial of the test
// says which of them are closed, and sends the others to the filter. The set is the test's own, signed with a key
// made for the test. Strategies of the lists: 3 and 4 cut the TCP stream only, and 2 cuts the TLS record, which is what
// a filter that reads each record alone (dpitest.NameInOneRecord) cannot follow.

const (
	addrOpen   = "192.0.2.1"  // example.com: the server
	addrClosed = "192.0.2.2"  // example.net: nothing answers
	addrFar    = "192.0.2.20" // the control site of the rest of the world
)

type chk struct {
	t     *testing.T
	flt   *dpitest.Filter
	clk   *fakeClock
	mem   *Memory
	f     *Flows
	roots *x509.CertPool

	mu       sync.Mutex
	starts   []int
	dials    int
	inDial   int
	maxDial  int
	dialed   []netip.AddrPort
	closed   map[string]bool                          // addresses that do not answer the SYN
	resolve  func(string) ([]netip.Addr, error)       // nil: the table above
	onDial   func()                                   // called at every Dial, no lock held
	dialWait time.Duration                            // how long a Dial takes
	inReq    int                                      // requests the server is answering now
	maxReq   int                                      // the most there have been at once
	page     int                                      // bytes of the page; 0: 4096; less: the server hangs up without an answer
	onReq    func(http.ResponseWriter, *http.Request) // called before the page is sent, no lock held
	reqPause time.Duration                            // how long the server holds a request: connections stay open for that long
}

// newChk makes the stand. quick is the list of strategies of every country of the set, h2 whether the server speaks it.
func newChk(t *testing.T, pred dpitest.Predicate, act dpitest.Action, quick []int, h2 bool) *chk {
	t.Helper()
	leakCheck(t)
	e := &chk{t: t, clk: newClock(), roots: x509.NewCertPool(), closed: map[string]bool{}}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.inReq++
		e.maxReq = max(e.maxReq, e.inReq)
		pause, page, hook := e.reqPause, e.page, e.onReq
		e.mu.Unlock()
		time.Sleep(pause)
		if hook != nil {
			hook(w, r)
		}
		if page < 0 {
			panic(http.ErrAbortHandler)
		}
		if page == 0 {
			page = 4096
		}
		w.Write(bytes.Repeat([]byte("x"), page))
		e.mu.Lock()
		e.inReq--
		e.mu.Unlock()
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // a probe that loses leaves a handshake half done
	srv.EnableHTTP2 = h2
	srv.TLS = &tls.Config{DynamicRecordSizingDisabled: true} // records of 16 KB, as most servers send them
	srv.StartTLS()
	t.Cleanup(srv.Close)
	e.roots.AddCert(srv.Certificate())
	e.flt = dpitest.New(t, srv.Listener.Addr().String(), pred, act)
	e.mem = OpenMemory("", e.clk.Now)
	e.mem.SetNetwork("check")
	e.f = New(Config{
		Memory:  e.mem,
		Set:     func() *sets.Set { return testSet(t, quick) },
		Country: func() string { return "aa" },
		Timing:  Timing{TMin: tStep, TMax: tStep, TSlack: tStep, Budget: tBudget},
		OnSend: func(c *net.TCPConn, num int, p dpi.Plan) {
			e.flt.Announce(c.LocalAddr(), p)
			e.mu.Lock()
			e.starts = append(e.starts, num)
			e.mu.Unlock()
		},
	})
	return e
}

// testSet is a set of six services, each with one part that is checked at example.com, a control site for the
// country "aa" and one for the rest of the world.
func testSet(t *testing.T, quick []int) *sets.Set {
	var svcs []string
	for i := 1; i <= 6; i++ {
		id, dom := fmt.Sprintf("s%d", i), fmt.Sprintf("s%d.example.com", i)
		if i == 1 {
			id, dom = "svc", "example.com"
		}
		svcs = append(svcs, fmt.Sprintf(`{"id":%q,"name":"Service","categories":["popular"],"parts":[
			{"id":"site","kind":"tls","domains":[%q],"checks":["https://example.com/"]}]}`, id, dom))
	}
	svcs = append(svcs, `{"id":"port","name":"Service","categories":["popular"],"parts":[
		{"id":"site","kind":"tls","domains":["port.example.com"],"checks":["https://example.com:8443/"]}]}`)
	q := strings.Trim(fmt.Sprint(quick), "[]")
	q = strings.ReplaceAll(q, " ", ",")
	data := fmt.Sprintf(`{"v":1,"seq":1,"date_unix":1796083200,
		"countries":{"aa":{"quick":[%s]},"*":{"quick":[%s]}},"categories":["popular"],"services":[%s],
		"controls":{"aa":["https://example.com/"],"*":["https://far.example.net/"]}}`, q, q, strings.Join(svcs, ","))
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(data)))
	s, err := sets.OpenWith(pub, []byte(data), []byte(sig), 0)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *chk) probe() Probe {
	return Probe{
		Roots: e.roots,
		Try:   2 * time.Second,
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if e.resolve != nil {
				return e.resolve(host)
			}
			switch {
			case host == "example.com":
				return []netip.Addr{netip.MustParseAddr(addrOpen)}, nil
			case host == "far.example.net":
				return []netip.Addr{netip.MustParseAddr(addrFar)}, nil
			}
			return []netip.Addr{netip.MustParseAddr(addrClosed)}, nil
		},
		Dial: func(ctx context.Context, to netip.AddrPort) (*net.TCPConn, error) {
			e.mu.Lock()
			e.dials++
			e.inDial++
			e.maxDial = max(e.maxDial, e.inDial)
			e.dialed = append(e.dialed, to)
			shut, hook, wait := e.closed[to.Addr().String()], e.onDial, e.dialWait
			e.mu.Unlock()
			defer func() { e.mu.Lock(); e.inDial--; e.mu.Unlock() }()
			if hook != nil {
				hook()
			}
			if wait > 0 {
				time.Sleep(wait)
			}
			if shut {
				return nil, context.DeadlineExceeded
			}
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.flt.Addr())
			if err != nil {
				return nil, err
			}
			return c.(*net.TCPConn), nil
		},
	}
}

func (e *chk) started() []int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.starts)
}

func (e *chk) count(num int) int {
	n := 0
	for _, s := range e.started() {
		if s == num {
			n++
		}
	}
	return n
}

var svcSite = Target{Service: "svc", Part: "site"}

// progress collects what Progress is told, and fails the test if two calls overlap.
type progress struct {
	t     *testing.T
	busy  atomic.Bool
	mu    sync.Mutex
	found []Found
}

func (p *progress) call(f Found) {
	if !p.busy.CompareAndSwap(false, true) {
		p.t.Error("Progress called while another call was running")
	}
	time.Sleep(2 * time.Millisecond) // a window for an overlap
	p.mu.Lock()
	p.found = append(p.found, f)
	p.mu.Unlock()
	p.busy.Store(false)
}

func (p *progress) outcomes() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, f := range p.found {
		out = append(out, f.Outcome)
	}
	return out
}

// 1. A name nothing filters is "self": the ordinary connection twice and nothing else, over http/1.1 and over h2.
func TestCheckSelf(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			e := newChk(t, dpitest.Never, dpitest.Silence, []int{3, 4, 2, 5}, h2)
			pr := &progress{t: t}
			p := e.probe()
			p.Progress = pr.call
			got := e.f.Check(ctx, []Target{svcSite, {Site: "Example.com."}}, p)
			if len(got) != 2 || got[0].Outcome != OutSelf || got[0].Strategy != 1 || got[0].Target != svcSite ||
				got[1].Outcome != OutSelf || got[1].Site != "Example.com." || got[0].At.IsZero() {
				t.Fatalf("found %+v", got)
			}
			if n := e.flt.Accepted(); n != 4 { // two for each target
				t.Errorf("%d connections, want 4", n)
			}
			if len(pr.found) != 2 {
				t.Errorf("progress heard %v", pr.outcomes())
			}
			if pa := e.mem.Parts(); len(pa) != 1 || pa[0].Service != "svc" || pa[0].Part != "site" || pa[0].Strategy != 1 {
				t.Errorf("parts %+v", pa)
			}
			if s, _, ok := e.mem.Site("example.com"); !ok || s != 1 {
				t.Errorf("own site: %d %v", s, ok)
			}
		})
	}
}

// helloOf is the ClientHello of an application to name: what the bridge hands to Open.
func helloOf(t *testing.T, name string) []byte {
	app, side := net.Pipe()
	defer app.Close()
	defer side.Close()
	go tls.Client(app, &tls.Config{ServerName: name}).Handshake()
	b, err := readRecord(side)
	check(t, err)
	return b
}

// 2. A filter that reads each record alone: of the first three strategies, the one that cuts the record opens it,
// whatever place it has in the batch; three loads by it, two of them to be sure, and no strategy of the next batch.
// Then a connection to the name starts at once with that strategy.
func TestCheckFindsABypass(t *testing.T) {
	e := newChk(t, dpitest.NameInOneRecord(dpitest.OutOfBand, "example.com"), dpitest.Silence, []int{3, 4, 2, 5}, false)
	p := e.probe()
	p.Try = time.Second // a probe that is dropped waits this long; a slow machine needs the room
	got := e.f.Check(ctx, []Target{svcSite}, p)
	if len(got) != 1 || got[0].Outcome != OutBypass || got[0].Strategy != 2 {
		t.Fatalf("found %+v", got)
	}
	if e.count(1) != 2 || e.count(3) != 1 || e.count(4) != 1 || e.count(2) != 3 || e.count(5) != 0 || e.flt.Accepted() != 7 {
		t.Errorf("started %v, %d connections", e.started(), e.flt.Accepted())
	}
	if pa := e.mem.Parts(); len(pa) != 1 || pa[0].Strategy != 2 {
		t.Errorf("parts %+v", pa)
	}
	if len(e.mem.cur.wins) != 0 || len(e.mem.cur.harms) != 0 {
		t.Errorf("a check counted a win or a harm: %v %v", e.mem.cur.wins, e.mem.cur.harms)
	}

	e.mu.Lock()
	e.starts = nil
	e.mu.Unlock()
	dial := func(c context.Context) (*net.TCPConn, error) {
		return e.probe().Dial(c, netip.MustParseAddrPort(addrOpen+":443"))
	}
	res, err := e.f.Open(ctx, "example.com", helloOf(t, "example.com"), dial)
	check(t, err)
	res.Conn.Close()
	if res.Strategy != 2 || !slices.Equal(e.started(), []int{2}) {
		t.Errorf("Open used %d, started %v", res.Strategy, e.started())
	}
}

// 3. A real connection that wrote the part after the check began is not overwritten, though the check found it open.
func TestCheckDoesNotOverwriteARealConnection(t *testing.T) {
	e := newChk(t, dpitest.Never, dpitest.Silence, []int{3, 4, 2, 5}, false)
	var once sync.Once
	e.onDial = func() {
		once.Do(func() {
			e.clk.Advance(time.Second)
			e.mem.record(e.mem.cur, verdict{t: target{name: "example.com", part: partKey{"svc", "site"}}, winner: 9})
		})
	}
	got := e.f.Check(ctx, []Target{svcSite}, e.probe())
	if len(got) != 1 || got[0].Outcome != OutSelf {
		t.Fatalf("found %+v", got)
	}
	if pa := e.mem.Parts(); len(pa) != 1 || pa[0].Strategy != 9 {
		t.Errorf("parts %+v", pa)
	}
	// What was there before the check began is replaced.
	e.onDial = nil
	e.clk.Advance(freshFor + time.Hour)
	if got := e.f.Check(ctx, []Target{svcSite}, e.probe()); len(got) != 1 || got[0].Outcome != OutSelf {
		t.Fatalf("found %+v", got)
	}
	if pa := e.mem.Parts(); len(pa) != 1 || pa[0].Strategy != 1 {
		t.Errorf("parts %+v", pa)
	}
}

// 4. Addresses that do not answer: "address_closed", and, when all of the targets are closed, the country's control
// opens and the control of the rest of the world does not connect, "allowlist" for every one.
func TestCheckAddressClosedAndAllowlist(t *testing.T) {
	sites := []Target{{Site: "a.example.net"}, {Site: "b.example.net"}}
	for _, tc := range []struct {
		name   string
		closed []string
		extra  []Target
		want   []string
	}{
		{"the country's control opens, the foreign one is closed", []string{addrClosed, addrFar}, nil, []string{OutAllowlist, OutAllowlist}},
		{"a foreign control connects", []string{addrClosed}, nil, []string{OutAddressClosed, OutAddressClosed}},
		{"the country's control is closed too", []string{addrClosed, addrFar, addrOpen}, nil, []string{OutAddressClosed, OutAddressClosed}},
		{"one target opens", []string{addrClosed, addrFar}, []Target{{Site: "example.com"}}, []string{OutAddressClosed, OutAddressClosed, OutSelf}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newChk(t, dpitest.Never, dpitest.Silence, []int{3, 4, 2, 5}, false)
			for _, a := range tc.closed {
				e.closed[a] = true
			}
			pr := &progress{t: t}
			p := e.probe()
			p.Progress = pr.call
			got := e.f.Check(ctx, append(slices.Clone(sites), tc.extra...), p)
			var outs []string
			for _, f := range got {
				outs = append(outs, f.Outcome)
				if f.Strategy != 0 && f.Outcome != OutSelf {
					t.Errorf("%+v has a strategy", f)
				}
			}
			if !slices.Equal(outs, tc.want) {
				t.Errorf("found %v, want %v", outs, tc.want)
			}
			if len(pr.found) != len(tc.want) {
				t.Errorf("progress heard %v", pr.outcomes())
			}
			for _, o := range pr.outcomes() { // a closed target is told only once it is known to be one
				if o == OutAddressClosed && slices.Contains(tc.want, OutAllowlist) {
					t.Errorf("progress heard address_closed of a target that is allowlist")
				}
			}
		})
	}
}

// 5. Nothing helps: connected, and the whole list is tried once, no more.
func TestCheckExhausted(t *testing.T) {
	quick := []int{3, 4, 5, 7} // cuts of the TCP stream: a filter that puts the record together is not troubled
	e := newChk(t, dpitest.NameInOneRecord(dpitest.OutOfBand, "example.com"), dpitest.Reset, quick, false)
	got := e.f.Check(ctx, []Target{svcSite}, e.probe())
	if len(got) != 1 || got[0].Outcome != OutExhausted || got[0].Strategy != 0 {
		t.Fatalf("found %+v", got)
	}
	if n := e.flt.Accepted(); n > 2+len(quick)+2 || n != 2+len(quick) {
		t.Errorf("%d connections", n)
	}
	if len(e.mem.Parts()) != 0 {
		t.Errorf("parts %+v", e.mem.Parts())
	}
}

// 6. Six targets never have more than four connections open: the server never answers more than four requests at once.
// The ordinary connection is refused, so that each target goes on to a batch of three strategies, which is where
// more than four connections could be wanted (two targets in work, three strategies each).
func TestCheckKeepsToFourConnections(t *testing.T) {
	e := newChk(t, dpitest.NameInOneRecord(dpitest.OutOfBand, "example.com"), dpitest.Reset, []int{2, 6, 18}, false)
	e.dialWait = 20 * time.Millisecond
	e.reqPause = 250 * time.Millisecond // a probe holds its connection while the server answers
	var ts []Target
	for _, id := range []string{"svc", "s2", "s3", "s4", "s5", "s6"} {
		ts = append(ts, Target{Service: id, Part: "site"})
	}
	got := e.f.Check(ctx, ts, e.probe())
	if len(got) != 6 {
		t.Fatalf("found %+v", got)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.maxReq < 3 || e.maxReq > 4 { // what the server saw: open connections, not Dial calls
		t.Errorf("most requests at a time: %d", e.maxReq)
	}
	if e.maxDial < 2 || e.maxDial > 4 {
		t.Errorf("most Dial at a time: %d", e.maxDial)
	}
	if e.dials != 6*7 { // each: two ordinary, three strategies, two to be sure
		t.Errorf("%d dials, want 42", e.dials)
	}
}

// 7. The context ends in the middle of a check: it returns within a second, with nothing left running and nothing
// written, though the probes had ten seconds to go.
func TestCheckStopsWhenCancelled(t *testing.T) {
	e := newChk(t, dpitest.NameByAddress("example.com"), dpitest.Silence, []int{3, 4, 2, 5}, false)
	base := runtime.NumGoroutine()
	p := e.probe()
	p.Try = 10 * time.Second
	pr := &progress{t: t}
	p.Progress = pr.call
	cctx, cancel := context.WithCancel(ctx)
	time.AfterFunc(300*time.Millisecond, cancel)
	var ts []Target
	for _, id := range []string{"svc", "s2", "s3"} {
		ts = append(ts, Target{Service: id, Part: "site"})
	}
	t0 := time.Now()
	got := e.f.Check(cctx, ts, p)
	if d := time.Since(t0); d > 300*time.Millisecond+time.Second {
		t.Errorf("returned %v after the start", d)
	}
	if len(got) != 0 || len(pr.found) != 0 || len(e.mem.Parts()) != 0 {
		t.Errorf("found %+v, progress %v, parts %+v", got, pr.outcomes(), e.mem.Parts())
	}
	end := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > base && time.Now().Before(end) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > base {
		t.Errorf("goroutines: %d before, %d after", base, n)
	}
	for end := time.Now().Add(2 * time.Second); e.flt.Active() > 0 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if n := e.flt.Active(); n != 0 {
		t.Errorf("%d connections are still open", n)
	}

	// A budget that ends is the same: the targets it did not finish are left out.
	p.Budget = 200 * time.Millisecond
	if got := e.f.Check(ctx, ts, p); len(got) != 0 {
		t.Errorf("after the budget: %+v", got)
	}
}

// 8. A name that does not resolve is "no_address", with an error or without an address; a target the set does not
// know is left out; Progress is heard once for each target, never two at a time; the port is the one asked for.
func TestCheckNoAddressAndProgress(t *testing.T) {
	e := newChk(t, dpitest.Never, dpitest.Silence, []int{3, 4, 2, 5}, false)
	e.resolve = func(host string) ([]netip.Addr, error) {
		switch host {
		case "example.com":
			return []netip.Addr{netip.MustParseAddr(addrOpen)}, nil
		case "gone.example.net":
			return nil, errors.New("lookup gone.example.net on 192.0.2.53: no such host")
		}
		return nil, nil
	}
	pr := &progress{t: t}
	p := e.probe()
	p.Progress = pr.call
	p.Port = 8443
	ts := []Target{{Site: "gone.example.net"}, svcSite, {Service: "zz", Part: "site"}, {Site: "empty.example.net"}}
	got := e.f.Check(ctx, ts, p)
	var outs []string
	for _, f := range got {
		outs = append(outs, f.Outcome)
	}
	if want := []string{OutNoAddress, OutSelf, OutNoAddress}; !slices.Equal(outs, want) {
		t.Errorf("found %v, want %v", outs, want)
	}
	if len(pr.found) != 3 {
		t.Errorf("progress heard %v", pr.outcomes())
	}
	for _, d := range e.dialed {
		if d.Port() != 8443 {
			t.Errorf("dialled %v", d)
		}
	}
	if len(e.mem.Parts()) != 1 {
		t.Errorf("parts %+v", e.mem.Parts())
	}
}

// 9. Without a known network nothing is checked: no connection is made.
func TestCheckWithoutANetwork(t *testing.T) {
	e := newChk(t, dpitest.Never, dpitest.Silence, []int{3, 4, 2, 5}, false)
	e.mem.SetNetwork("")
	if got := e.f.Check(ctx, []Target{svcSite}, e.probe()); got != nil || e.dials != 0 {
		t.Errorf("found %+v after %d dials", got, e.dials)
	}
	e.mem.SetNetwork("check")
	p := e.probe()
	p.Dial = nil
	if got := e.f.Check(ctx, []Target{svcSite}, p); got != nil {
		t.Errorf("found %+v without a Dial", got)
	}
}

// 10. The first two addresses are tried in turn, IPv4 first: a closed one is passed over, an IPv6 one is not reached.
func TestCheckTriesTheSecondAddress(t *testing.T) {
	e := newChk(t, dpitest.Never, dpitest.Silence, []int{3, 4, 2, 5}, false)
	e.closed[addrClosed] = true
	e.resolve = func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr(addrClosed), netip.MustParseAddr(addrOpen)}, nil
	}
	got := e.f.Check(ctx, []Target{svcSite}, e.probe())
	if len(got) != 1 || got[0].Outcome != OutSelf {
		t.Fatalf("found %+v", got)
	}
	for _, d := range e.dialed {
		if d.Addr().Is6() {
			t.Errorf("dialled %v", d)
		}
	}
	if len(e.dialed) != 4 { // each of the two loads: the closed address, then the open one
		t.Errorf("dialled %v", e.dialed)
	}
}

// 3b. The network changes while the check runs: what it found is not credited to the new one, nor to the old.
func TestCheckDoesNotCreditAnotherNetwork(t *testing.T) {
	e := newChk(t, dpitest.Never, dpitest.Silence, []int{3, 4, 2, 5}, false)
	var once sync.Once
	e.onDial = func() { once.Do(func() { e.mem.SetNetwork("other") }) }
	got := e.f.Check(ctx, []Target{svcSite}, e.probe())
	if len(got) != 1 || got[0].Outcome != OutSelf {
		t.Fatalf("found %+v", got)
	}
	e.mem.SetNetwork("check")
	if pa := e.mem.Parts(); len(pa) != 0 {
		t.Errorf("parts of the first network %+v", pa)
	}
}

// 11. A Budget too short for the work leaves results for the targets that were reached, not none for all of them half done.
func TestCheckShortBudgetFinishesSome(t *testing.T) {
	e := newChk(t, dpitest.NameByAddress("example.com"), dpitest.Silence, []int{3, 4, 5}, false)
	p := e.probe()
	p.Try = 300 * time.Millisecond
	p.Budget = 2400 * time.Millisecond
	var ts []Target
	for range 16 {
		ts = append(ts, Target{Site: "example.com"})
	}
	got := e.f.Check(ctx, ts, p)
	if len(got) < 3 {
		t.Errorf("%d of 16 targets finished", len(got))
	}
	for _, f := range got {
		if f.Outcome != OutExhausted {
			t.Errorf("found %+v", f)
		}
	}
}

// 12. A real connection that confirms the strategy kept for a part after the check began is as good as one that wrote it:
// the check does not replace it, though the value is the same and its time is not moved. A fresh strategy is not taken
// down to "as it is" by a check either, and a strategy the watchdog has just dropped is not put back.
func TestCheckLeavesWhatARealConnectionConfirmed(t *testing.T) {
	pk := partKey{"svc", "site"}
	mt := target{name: "example.com", part: pk}
	t.Run("confirmed", func(t *testing.T) {
		e := newChk(t, dpitest.Never, dpitest.Silence, []int{3, 4, 2, 5}, false)
		e.mem.record(e.mem.cur, verdict{t: mt, winner: 6})
		e.clk.Advance(10 * time.Minute)
		e.onDial = func() {
			e.clk.Advance(time.Second)
			e.mem.record(e.mem.cur, verdict{t: mt, winner: 6})
		}
		e.f.Check(ctx, []Target{svcSite}, e.probe())
		if pa := e.mem.Parts(); len(pa) != 1 || pa[0].Strategy != 6 {
			t.Errorf("parts %+v", pa)
		}
	})
	t.Run("fresh", func(t *testing.T) {
		e := newChk(t, dpitest.Never, dpitest.Silence, []int{3, 4, 2, 5}, false)
		e.mem.record(e.mem.cur, verdict{t: mt, winner: 6})
		e.clk.Advance(time.Hour)
		e.f.Check(ctx, []Target{svcSite}, e.probe())
		if pa := e.mem.Parts(); len(pa) != 1 || pa[0].Strategy != 6 {
			t.Errorf("parts %+v", pa)
		}
	})
	t.Run("dropped", func(t *testing.T) {
		e := newChk(t, dpitest.Never, dpitest.Silence, []int{3, 4, 2, 5}, false)
		e.mem.record(e.mem.cur, verdict{t: mt, winner: 6})
		e.clk.Advance(time.Hour)
		e.onDial = func() {
			e.clk.Advance(time.Second)
			for range guardFails { // the strategy stays silent where plain answers, guardFails times
				e.mem.record(e.mem.cur, verdict{t: mt, first: 6, src: srcPart, winner: 1})
			}
		}
		got := e.f.Check(ctx, []Target{svcSite}, e.probe())
		if len(got) != 1 || got[0].Outcome != OutSelf {
			t.Fatalf("found %+v", got)
		}
		if pa := e.mem.Parts(); len(pa) != 0 {
			t.Errorf("parts %+v", pa)
		}
	})
}

// 13. A check that is cut short with nothing but closed targets has not found out whether they are closed or
// allowed-only: it says nothing of them, to Progress or in the result.
func TestCheckCutShortSaysNothingOfClosedTargets(t *testing.T) {
	e := newChk(t, dpitest.NameByAddress("example.com"), dpitest.Silence, []int{3, 4, 2, 5}, false)
	e.closed[addrClosed] = true
	p := e.probe()
	p.Try = 10 * time.Second
	pr := &progress{t: t}
	p.Progress = pr.call
	cctx, cancel := context.WithCancel(ctx)
	time.AfterFunc(500*time.Millisecond, cancel)
	got := e.f.Check(cctx, []Target{{Site: "a.example.net"}, {Site: "b.example.net"}, {Site: "example.com"}}, p)
	if len(got) != 0 || len(pr.found) != 0 {
		t.Errorf("found %+v, progress %v", got, pr.outcomes())
	}
}

// 14. The port of a check address is not the probe's to choose: such a part is left out, and nothing is dialled.
func TestCheckLeavesOutAnAddressWithAPort(t *testing.T) {
	e := newChk(t, dpitest.Never, dpitest.Silence, []int{3, 4, 2, 5}, false)
	if got := e.f.Check(ctx, []Target{{Service: "port", Part: "site"}}, e.probe()); got != nil || e.dials != 0 {
		t.Errorf("found %+v after %d dials", got, e.dials)
	}
}
