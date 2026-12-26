package flow

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mistgate/mistgate-bypass/dpi"
	"github.com/mistgate/mistgate-bypass/dpitest"
	"github.com/mistgate/mistgate-bypass/sets"
)

// A path that carries the start of a large answer and drops the rest: dpitest passes the first bytes of the server on
// (the handshake among them) and then falls silent. The page is 256 KiB.

const stallName = "stall.example.com"

var stallSite = Target{Site: stallName}

// newStall makes the stand: the connections pred matches are cut after n bytes, and lines are the pages asked whether
// the line carries a large answer.
func newStall(t *testing.T, pred dpitest.Predicate, act dpitest.Action, n int, h2 bool, lines ...string) (*chk, Probe) {
	t.Helper()
	e := newChk(t, pred, act, []int{3, 4, 2, 5}, h2)
	e.page = 256 << 10
	e.flt.SetAfter(n)
	was := lineChecks
	lineChecks = lines
	t.Cleanup(func() { lineChecks = was })
	p := e.probe()
	p.quiet, p.body = 400*time.Millisecond, 800*time.Millisecond
	return e, p
}

// The freeze is told from an open page wherever it sets in, it is not a win, and what real connections have taught
// about the site stays as it was.
func TestCheckStalls(t *testing.T) {
	for _, kib := range []int{5, 16, 25, 34} { // 5: inside the first TLS record, before the headers can be read
		for _, h2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d KiB h2=%v", kib, h2), func(t *testing.T) {
				e, p := newStall(t, dpitest.NameByAddress(stallName), dpitest.Silence, kib<<10, h2, "https://example.com/")
				e.mem.record(e.mem.cur, verdict{t: target{name: stallName, own: true}, winner: 6})
				e.clk.Advance(freshFor + time.Hour)
				got := e.f.Check(ctx, []Target{stallSite}, p)
				if len(got) != 1 || got[0].Outcome != OutStalls || got[0].Strategy != 0 {
					t.Fatalf("found %+v", got)
				}
				if s, _, ok := e.mem.Site(stallName); !ok || s != 6 {
					t.Errorf("memory now says %d %v, want 6", s, ok)
				}
			})
		}
	}
}

// A strategy that brings the whole page past the freeze is a win like any other, and one that freezes too is not.
func TestCheckFindsAWayPastAStall(t *testing.T) {
	e, p := newStall(t, dpitest.NameInOneRecord(dpitest.OutOfBand, stallName), dpitest.Silence, 16<<10, false, "https://example.com/")
	got := e.f.Check(ctx, []Target{stallSite}, p)
	if len(got) != 1 || got[0].Outcome != OutBypass || got[0].Strategy != 2 {
		t.Fatalf("found %+v", got)
	}
	if s, _, ok := e.mem.Site(stallName); !ok || s != 2 {
		t.Errorf("memory says %d %v, want 2", s, ok)
	}
}

// While the check looks for the way, the person opens the site: the ordinary connection brings its first bytes, and the
// ladder writes that down. It does not outweigh the way found; a strategy that a connection opened with does,
// and so does an ordinary connection where the check saw no freeze.
func TestCheckKeepsAWayPastAStall(t *testing.T) {
	for _, c := range []struct {
		name              string
		after, live, want int
	}{{"opened as it is", 16 << 10, 1, 2}, {"opened with a strategy", 16 << 10, 5, 5}, {"opened where the check saw silence", 0, 1, 1}} {
		for _, target := range []Target{stallSite, svcSite} {
			t.Run(c.name+", "+target.Site+target.Service, func(t *testing.T) {
				mt := liveTarget(target)
				named, line := dpitest.NameInOneRecord(dpitest.OutOfBand, mt.name), dpitest.NameInOneRecord(dpitest.OutOfBand, "line.example.com")
				pred := func(f dpitest.Flight) bool { return named(f) && !line(f) } // example.com is in the control's name too
				e, p := newStall(t, pred, dpitest.Silence, c.after, false, "https://line.example.com/")
				e.mem.record(e.mem.cur, verdict{t: mt, fail: failUnreachable, pause: time.Second}) // a part's name has a record of its own then
				e.clk.Advance(2 * time.Second)
				var once sync.Once
				e.onDial = func() {
					once.Do(func() {
						e.clk.Advance(time.Second)
						e.mem.record(e.mem.cur, verdict{t: mt, winner: c.live})
					})
				}
				if got := e.f.Check(ctx, []Target{target}, p); len(got) != 1 || got[0].Outcome != OutBypass || got[0].Strategy != 2 {
					t.Fatalf("found %+v", got)
				}
				s, _, _ := e.mem.Site(mt.name)
				if pa := e.mem.Parts(); len(pa) == 1 {
					s = pa[0].Strategy
				}
				if s != c.want {
					t.Errorf("memory says %d, want %d", s, c.want)
				}
				if _, h := e.mem.plan(mt); h.first != c.want && c.want > 1 {
					t.Errorf("the next connection starts with %d, want %d", h.first, c.want)
				}
			})
		}
	}
}

func liveTarget(t Target) target {
	if t.Site != "" {
		return target{name: t.Site, own: true}
	}
	return target{name: "example.com", part: partKey{t.Service, t.Part}}
}

// Targets that freeze use the Budget up: the closed one was settled before them, and keeps its result.
func TestCheckStallsLeaveTheClosedOnes(t *testing.T) {
	e, p := newStall(t, dpitest.NameByAddress(stallName), dpitest.Silence, 16<<10, false, "https://example.com/")
	e.closed[addrFar] = true
	pr := &progress{t: t}
	p.Progress, p.Budget = pr.call, 2500*time.Millisecond
	closed := Target{Site: "far.example.net"}
	got := e.f.Check(ctx, []Target{closed, stallSite, stallSite, stallSite, stallSite}, p)
	if len(got) == 5 {
		t.Fatal("the Budget was enough for all of them")
	}
	if len(got) == 0 || got[0].Target != closed || got[0].Outcome != OutAddressClosed {
		t.Errorf("found %+v", got)
	}
	told := 0
	for _, f := range pr.found {
		if f.Target == closed {
			told++
		}
	}
	if told != 1 || len(pr.found) != len(got) {
		t.Errorf("progress %v, found %+v", pr.outcomes(), got)
	}
}

// A short look reads the start of the page. It says so, it never says that a page freezes, and a strategy the memory has,
// however old, is not taken away by it: it may be there because the download froze.
func TestCheckShortLook(t *testing.T) {
	for _, target := range []Target{stallSite, svcSite} {
		mt := liveTarget(target)
		e, p := newStall(t, dpitest.NameByAddress(mt.name), dpitest.Silence, 16<<10, false)
		p.Short = true
		for _, had := range []int{0, 6} { // what the memory has
			if had != 0 {
				e.mem.record(e.mem.cur, verdict{t: mt, winner: had})
				e.clk.Advance(freshFor + time.Hour)
			}
			got := e.f.Check(ctx, []Target{target}, p)
			if len(got) != 1 || got[0].Outcome != OutSelf || !got[0].Short {
				t.Fatalf("%v: found %+v", target, got)
			}
			s, _, _ := e.mem.Site(mt.name)
			if pa := e.mem.Parts(); len(pa) == 1 {
				s = pa[0].Strategy
			}
			if s != max(had, 1) {
				t.Errorf("%v: memory says %d, had %d", target, s, had)
			}
		}
	}
	t.Run("a strategy", func(t *testing.T) {
		e, p := newStall(t, dpitest.NameInOneRecord(dpitest.OutOfBand, stallName), dpitest.Silence, 0, false)
		p.Short = true
		e.onReq = func(w http.ResponseWriter, _ *http.Request) { // a look at more than the start fails
			w.Write(make([]byte, 8<<10))
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		if got := e.f.Check(ctx, []Target{stallSite}, p); len(got) != 1 || got[0].Outcome != OutBypass || got[0].Strategy != 2 || !got[0].Short {
			t.Errorf("found %+v", got)
		}
	})
	t.Run("nothing opens", func(t *testing.T) {
		for _, cands := range [][]int{{3, 4}, nil} {
			e, p := newStall(t, dpitest.NameByAddress(stallName), dpitest.Silence, 0, false)
			e.ownDial(t, cands, func([]byte) bool { return false })
			p.Short = true
			if got := e.f.Check(ctx, []Target{stallSite}, p); len(got) != 1 || got[0].Outcome != OutExhausted || !got[0].Short {
				t.Errorf("strategies %v: found %+v", cands, got)
			}
		}
	})
}

// What a short look says of a page: that it opened, and never that the line carries a large answer or that it froze.
func TestShortLookSaysLittle(t *testing.T) {
	for _, pause := range []bool{false, true} { // after the headers, longer than quiet
		e, p := newStall(t, dpitest.Never, dpitest.Silence, 0, false)
		u := fetcher{f: e.f, dial: p.Dial, roots: p.Roots, port: uint16(p.Port), try: time.Second, quiet: 50 * time.Millisecond, body: time.Second, sem: make(chan struct{}, 1)}
		addrs, err := p.Resolve(ctx, stallName)
		if err != nil {
			t.Fatal(err)
		}
		if pause {
			e.onReq = func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				time.Sleep(300 * time.Millisecond)
			}
		}
		r := u.fetch(ctx, stallName, "/", addrs, plain(), true)
		if !r.opened || r.full || r.stalled || u.got.Load() != 0 {
			t.Errorf("pause %v: %+v, %d bytes counted", pause, r, u.got.Load())
		}
	}
}

// ownDial makes the ordinary connections to the sites that pred names fail at once, so that a strategy is looked for.
func (e *chk) ownDial(t *testing.T, cands []int, pred func(hello []byte) bool) {
	e.f = New(Config{
		Memory: e.mem, Set: func() *sets.Set { return testSet(t, cands) }, Country: func() string { return "aa" },
		Timing: Timing{TMin: tStep, TMax: tStep, TSlack: tStep, Budget: tBudget},
		OnSend: func(c *net.TCPConn, num int, pl dpi.Plan) {
			e.flt.Announce(c.LocalAddr(), pl)
			if num == 1 && pred(pl[0].Data) {
				c.Close()
			}
		},
	})
}

// 3 and 4 freeze after the start and 2 does not: a look at the start takes 3 for good, and the memory keeps 2.
func TestShortLookKeepsTheWayPastAStall(t *testing.T) {
	for _, target := range []Target{stallSite, svcSite} {
		mt := liveTarget(target)
		named, line := dpitest.NameInOneRecord(dpitest.OutOfBand, mt.name), dpitest.NameInOneRecord(dpitest.OutOfBand, "line.example.com")
		e, p := newStall(t, func(f dpitest.Flight) bool { return named(f) && !line(f) }, dpitest.Silence, 16<<10, false)
		e.ownDial(t, []int{3, 4, 2, 5}, func([]byte) bool { return true })
		for _, short := range []bool{false, true} {
			p.Short = short
			want := 2
			if short {
				want = 3
			}
			if got := e.f.Check(ctx, []Target{target}, p); len(got) != 1 || got[0].Strategy != want {
				t.Fatalf("short %v: found %+v", short, got)
			}
			if _, h := e.mem.plan(mt); h.first != 2 {
				t.Errorf("%v, short %v: the next connection starts with %d", target, short, h.first)
			}
			e.clk.Advance(time.Minute)
		}
	}
}

// The record of the name goes before that of the part: a strategy it had before the check, which freezes, gives way,
// whether the ordinary connection freezes too or is cut at once.
func TestCheckReplacesAnOldWayOfTheName(t *testing.T) {
	for _, cut := range []bool{false, true} {
		mt := liveTarget(svcSite)
		named, line := dpitest.NameInOneRecord(dpitest.OutOfBand, mt.name), dpitest.NameInOneRecord(dpitest.OutOfBand, "line.example.com")
		e, p := newStall(t, func(f dpitest.Flight) bool { return named(f) && !line(f) }, dpitest.Silence, 16<<10, false, "https://line.example.com/")
		e.ownDial(t, []int{3, 4, 2, 5}, func([]byte) bool { return cut })
		e.mem.record(e.mem.cur, verdict{t: mt, fail: failUnreachable, pause: time.Second})
		e.clk.Advance(time.Minute)
		e.mem.record(e.mem.cur, verdict{t: mt, winner: 5, ladder: true})
		e.clk.Advance(time.Hour)
		if _, h := e.mem.plan(mt); h.first != 5 {
			t.Fatalf("the stand starts with %d", h.first)
		}
		if got := e.f.Check(ctx, []Target{svcSite}, p); len(got) != 1 || got[0].Strategy != 2 {
			t.Fatalf("cut %v: found %+v", cut, got)
		}
		if _, h := e.mem.plan(mt); h.first != 2 {
			t.Errorf("cut %v: the next connection starts with %d", cut, h.first)
		}
	}
}

// What says nothing against the way of the name leaves it: a page that opens as it is, and a look at the start of one.
func TestCheckLeavesTheWayOfTheName(t *testing.T) {
	mt := liveTarget(svcSite)
	e, p := newStall(t, dpitest.NameInOneRecord(dpitest.OutOfBand, mt.name), dpitest.Silence, 16<<10, false)
	e.mem.record(e.mem.cur, verdict{t: mt, fail: failUnreachable, pause: time.Second})
	e.clk.Advance(time.Minute)
	e.mem.record(e.mem.cur, verdict{t: mt, winner: 5, ladder: true})
	e.clk.Advance(freshFor + time.Hour)
	e.flt.SetAfter(1 << 20) // the whole page comes
	for _, want := range []int{1, 3} {
		if got := e.f.Check(ctx, []Target{svcSite}, p); len(got) != 1 || got[0].Strategy != want {
			t.Fatalf("found %+v, want %d", got, want)
		}
		if n := e.mem.lookup(e.mem.cur, mt); n == nil || n.strategy != 5 {
			t.Errorf("after %d the name says %+v", want, n)
		}
		p.Short = true
		e.ownDial(t, []int{3, 4, 2, 5}, func([]byte) bool { return true })
	}
}

// Targets that need a strategy read much more than their part of the limit; the one that froze still has its quarter.
func TestCheckKeepsTrafficForAStall(t *testing.T) {
	e, p := newStall(t, dpitest.NameInOneRecord(dpitest.OutOfBand, stallName), dpitest.Silence, 16<<10, false, "https://line.example.com/")
	e.ownDial(t, []int{2, 6, 18}, func(hello []byte) bool {
		return !bytes.Contains(hello, []byte(stallName)) && !bytes.Contains(hello, []byte("line.example.com"))
	})
	p.traffic = 800 << 10 // the quarter is twice what the control page takes
	ts := []Target{stallSite}
	for range 8 {
		ts = append(ts, Target{Site: "example.com"})
	}
	got := e.f.Check(ctx, ts, p)
	if len(got) != len(ts) || got[0].Outcome != OutBypass || got[0].Strategy != 2 {
		t.Errorf("found %+v", got)
	}
}

// The traffic of a check is limited: what is left of the targets gets a short look, and a part is kept for those that
// freeze. 20 pages of 64 KiB, twice each, are over the limit.
func TestCheckTrafficIsLimited(t *testing.T) {
	e, p := newStall(t, dpitest.NameInOneRecord(dpitest.OutOfBand, stallName), dpitest.Silence, 16<<10, false)
	ts := []Target{stallSite}
	for range 20 {
		ts = append(ts, Target{Site: "example.com"})
	}
	got := e.f.Check(ctx, ts, p)
	if len(got) != len(ts) {
		t.Fatalf("%d results of %d", len(got), len(ts))
	}
	if got[0].Outcome != OutBypass || got[0].Strategy != 2 || got[0].Short {
		t.Errorf("the target that froze: %+v", got[0])
	}
	whole := 0
	for _, f := range got[1:] {
		if f.Outcome != OutSelf {
			t.Errorf("found %+v", f)
		}
		if !f.Short {
			whole++
		}
	}
	if whole < 3 || whole > 8 { // about 96 KiB come for each connection, of a page of 256; the limit is 768 KiB here
		t.Errorf("%d pages read whole", whole)
	}
}

// When the traffic is used up, a target that froze has no result: a short look would call the first strategy good.
func TestCheckStallWithoutTraffic(t *testing.T) {
	e, p := newStall(t, dpitest.NameByAddress(stallName), dpitest.Silence, 16<<10, false, "https://example.com/")
	p.traffic = 150 << 10 // the page of example.com twice, and the start of the other
	if got := e.f.Check(ctx, []Target{stallSite, {Site: "example.com"}}, p); len(got) != 1 || got[0].Outcome != OutSelf || got[0].Short {
		t.Errorf("found %+v", got)
	}
	p.traffic = 20 << 10 // the quarter that is kept goes on the first of the controls, which freezes too
	lineChecks = []string{"https://" + stallName + "/", "https://example.com/"}
	n := e.flt.Accepted()
	if got := e.f.Check(ctx, []Target{stallSite}, p); len(got) != 0 || e.flt.Accepted() != n+3 {
		t.Errorf("found %+v, %d connections", got, e.flt.Accepted()-n)
	}
	// with no strategy to try nothing more is read: the looks were whole, and the result says so
	lineChecks = []string{"https://example.com/"}
	e.ownDial(t, nil, func([]byte) bool { return false })
	if got := e.f.Check(ctx, []Target{stallSite}, p); len(got) != 1 || got[0].Outcome != OutStalls || got[0].Short {
		t.Errorf("found %+v", got)
	}
}

// The Budget ends while targets that no strategy opens are worked on: the closed one keeps its result here too.
func TestCheckExhaustedLeaveTheClosedOnes(t *testing.T) {
	e, p := newStall(t, dpitest.NameByAddress(stallName), dpitest.Silence, 0, false)
	e.closed[addrFar] = true
	p.Try, p.Budget = 300*time.Millisecond, 2500*time.Millisecond
	ts := []Target{{Site: "far.example.net"}}
	for range 16 {
		ts = append(ts, stallSite)
	}
	got := e.f.Check(ctx, ts, p)
	if len(got) < 2 || len(got) == len(ts) || got[0].Outcome != OutAddressClosed || got[1].Outcome != OutExhausted {
		t.Errorf("found %+v", got)
	}
}

// When nothing is known to bring a large answer on this line, a freeze says nothing about the target.
func TestCheckStallNeedsAControl(t *testing.T) {
	t.Run("the control freezes too", func(t *testing.T) {
		e, p := newStall(t, dpitest.NameByAddress("example.com"), dpitest.Silence, 16<<10, false, "https://example.com/")
		if got := e.f.Check(ctx, []Target{stallSite}, p); len(got) != 0 {
			t.Errorf("found %+v", got)
		}
	})
	t.Run("the control is short", func(t *testing.T) {
		e, p := newStall(t, dpitest.NameByAddress(stallName), dpitest.Silence, 5<<10, false, "https://example.com/")
		e.page = 16 << 10
		if got := e.f.Check(ctx, []Target{stallSite}, p); len(got) != 0 {
			t.Errorf("found %+v", got)
		}
	})
	t.Run("the second control answers", func(t *testing.T) {
		e, p := newStall(t, dpitest.NameByAddress(stallName), dpitest.Silence, 16<<10, false, "https://"+stallName+"/", "https://example.com/")
		if got := e.f.Check(ctx, []Target{stallSite}, p); len(got) != 1 || got[0].Outcome != OutStalls {
			t.Errorf("found %+v", got)
		}
	})
	t.Run("another target has come whole", func(t *testing.T) {
		e, p := newStall(t, dpitest.NameByAddress(stallName), dpitest.Silence, 16<<10, false)
		for _, ts := range [][]Target{{{Site: "example.com"}, stallSite}, {stallSite, stallSite, {Site: "example.com"}}} { // in any order
			var outs []string
			for _, f := range e.f.Check(ctx, ts, p) {
				outs = append(outs, f.Outcome)
			}
			if len(outs) != len(ts) || slices.Index(outs, OutSelf) != slices.Index(ts, Target{Site: "example.com"}) || slices.Contains(outs, OutExhausted) {
				t.Errorf("%v: found %v", ts, outs)
			}
		}
	})
	t.Run("no strategy is tried without one", func(t *testing.T) {
		e, p := newStall(t, dpitest.NameByAddress("example.com"), dpitest.Silence, 16<<10, false, "https://example.com/")
		if got := e.f.Check(ctx, []Target{stallSite}, p); len(got) != 0 || e.flt.Accepted() != 3 { // twice as it is, and the control
			t.Errorf("found %+v, %d connections", got, e.flt.Accepted())
		}
	})
}

// Targets that freeze are the last to be worked on: a Budget too short for them still gives the others.
func TestCheckStallsDoNotHoldUpTheOthers(t *testing.T) {
	e, p := newStall(t, dpitest.NameByAddress(stallName), dpitest.Silence, 16<<10, false)
	p.Budget = 2500 * time.Millisecond
	got := e.f.Check(ctx, []Target{stallSite, stallSite, stallSite, stallSite, {Site: "example.com"}}, p)
	if len(got) == 5 || !slices.ContainsFunc(got, func(f Found) bool { return f.Site == "example.com" && f.Outcome == OutSelf }) {
		t.Errorf("found %+v", got)
	}
}

// A connection that is broken in the middle of the page is not a freeze, and not an open page either.
func TestCheckResetIsNotAStall(t *testing.T) {
	e, p := newStall(t, dpitest.NameByAddress(stallName), dpitest.Reset, 16<<10, false, "https://example.com/")
	got := e.f.Check(ctx, []Target{stallSite}, p)
	if len(got) != 1 || got[0].Outcome != OutExhausted {
		t.Errorf("found %+v", got)
	}
}

// A slow site is open: its bytes keep coming, though one TLS record of 16 KiB takes longer than the silence that
// means a freeze, and the page is not over when the time for it is.
func TestCheckSlowSiteIsAlive(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			e, p := newStall(t, dpitest.Never, dpitest.Silence, 0, h2)
			e.flt.SetPace(1<<10, 60*time.Millisecond)
			got := e.f.Check(ctx, []Target{stallSite}, p)
			if len(got) != 1 || got[0].Outcome != OutSelf {
				t.Errorf("found %+v", got)
			}
		})
	}
}

// Headers are the start of an answer however short they are; the tickets and settings a server sends by itself are not.
func TestCheckWhereAnAnswerBegins(t *testing.T) {
	for _, c := range []struct {
		name    string
		headers bool          // they come at once
		body    time.Duration // when the rest comes
		want    string
	}{
		{"headers and then silence", true, 10 * time.Second, OutStalls},
		{"silence", false, 10 * time.Second, OutExhausted},
		{"a body later than Try", true, 1500 * time.Millisecond, OutSelf},
	} {
		for _, h2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s h2=%v", c.name, h2), func(t *testing.T) {
				e, p := newStall(t, dpitest.Never, dpitest.Silence, 0, h2, "https://example.com/")
				p.Try = time.Second
				if c.want == OutSelf {
					p.quiet = 3 * time.Second
				}
				e.onReq = func(w http.ResponseWriter, r *http.Request) {
					if r.Host != stallName {
						return
					}
					if c.headers {
						w.WriteHeader(200)
						w.(http.Flusher).Flush()
					}
					select {
					case <-r.Context().Done():
					case <-time.After(c.body):
					}
				}
				got := e.f.Check(ctx, []Target{stallSite}, p)
				if len(got) != 1 || got[0].Outcome != c.want {
					t.Errorf("found %+v, want %s", got, c.want)
				}
			})
		}
	}
}

// A server that ends the connection without an answer has not opened the page.
func TestCheckHangUpIsNotAShortPage(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		e, p := newStall(t, dpitest.Never, dpitest.Silence, 0, h2)
		e.page = -1
		got := e.f.Check(ctx, []Target{stallSite}, p)
		if len(got) != 1 || got[0].Outcome != OutExhausted {
			t.Errorf("h2=%v: found %+v", h2, got)
		}
	}
}

// A short page that has come whole is open; whether the path freezes on a large one cannot be told from it.
func TestCheckShortPageIsOpen(t *testing.T) {
	e, p := newStall(t, dpitest.NameByAddress(stallName), dpitest.Silence, 16<<10, false)
	e.page = 1600
	got := e.f.Check(ctx, []Target{stallSite}, p)
	if len(got) != 1 || got[0].Outcome != OutSelf {
		t.Errorf("found %+v", got)
	}
}
