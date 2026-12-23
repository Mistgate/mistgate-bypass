package flow

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/mistgate/mistgate-bypass/sets"
)

// Tests of what a ladder takes from the list of the set: what the ladders of the name before it, that found nothing, have
// not tried, for as long as the network is the same one.

// patient waits long for an answer: broken connections end at once, and a busy machine does not start the next one early.
var patient = Timing{TMin: time.Second, TMax: time.Second, Budget: 20 * time.Second}

// broken answers every connection with bytes that are not TLS: each attempt ends at once, and so does the ladder.
func broken(int) (time.Duration, []byte) { return 0, []byte("HTTP/1.1 403\r\n\r\n") }

// noWay is one Open that finds nothing; it returns the strategies it started.
func (l *lab) noWay(name string) []int {
	l.t.Helper()
	l.s.reset()
	if res, err, _ := l.open(ctx, name); !errors.Is(err, ErrNoWay) {
		l.t.Fatalf("%s: strategy %d, %v", name, res.Strategy, err)
	}
	return l.s.started()
}

// Every strategy of the lists that people really get is tried within as many ladders as the list needs. A ladder has room
// for four of the list; the strategy that has won on the network takes one place in each, and so does one remembered
// for the name, fresh or stale, that has stopped working.
func TestLaddersGoThroughTheWholeList(t *testing.T) {
	for _, c := range []struct{ list, country, name string }{
		{"ru", "ru", "blocked.example.org"},
		{"tr", "tr", "blocked.example.org"},
		{"ru video", "ru", "rr1.googlevideo.com"},
		{"ru api", "ru", "youtubei.googleapis.com"},
	} {
		set := sets.Embedded()
		cands, tg := set.Site(c.country), target{name: c.name}
		if m, ok := set.Match(c.name); ok {
			cands, tg.part = set.Candidates(c.country, m), partKey{m.Service.ID, m.Part.ID}
		}
		best, third := cands[0].Num, cands[2].Num
		for _, k := range []struct {
			memory     string
			won        int // the strategy that has opened another name here; 0: none has
			remembered int // the one remembered for this name
			stale      bool
			room       int // places a ladder has for the ones that are neither
		}{
			{"nothing", 0, 0, false, 4},
			{"won elsewhere", best, 0, false, 3},
			{"remembered", 0, best, false, 3},
			{"stale", 0, best, true, 3},
			{"remembered, another won", best, third, false, 2},
			{"stale, another won", best, third, true, 2},
		} {
			t.Run(c.list+", "+k.memory, func(t *testing.T) {
				l := newLab(t, broken, patient, func(cfg *Config) { cfg.Country = func() string { return c.country } })
				rest := len(cands)
				if k.won != 0 {
					win(l.mem, target{name: "opened.example.net"}, 1, k.won, srcNone)
					rest--
				}
				if k.remembered != 0 {
					win(l.mem, tg, 1, k.remembered, srcNone)
					rest--
				}
				if k.stale {
					l.clk.Advance(freshFor + time.Hour)
				}
				var tried []int
				for range (rest + k.room - 1) / k.room {
					got := l.noWay(c.name)
					if len(got) > 5 || (k.won != 0 && !slices.Contains(got, k.won)) {
						t.Errorf("a ladder started %v; %d has won here", got, k.won)
					}
					tried = append(tried, got...)
					l.clk.Advance(10*time.Minute + time.Second) // the name may have another ladder
				}
				for _, s := range cands {
					if !slices.Contains(tried, s.Num) {
						t.Errorf("strategy %d was never tried: %v", s.Num, tried)
					}
				}
			})
		}
	}
}

// The caller repeats the network every few minutes, which ends the marks of names that are down. The next ladder still
// takes what the ones before it have not tried, or the ones after the fourth would never be tried.
func TestTheSameNetworkToldAgainKeepsWhatWasTried(t *testing.T) {
	list := ladderOf("ru")
	l := newLab(t, broken, patient)
	for i := range 3 {
		if got, want := l.noWay("blocked.example.org"), append([]int{1}, list[4*i:4*i+4]...); !slices.Equal(got, want) {
			t.Fatalf("ladder %d started %v, want %v", i+1, got, want)
		}
		l.mem.SetNetwork("lab")
	}
}

// A ladder that finds nothing by bad luck (a moment with no network) does not put off what works on the network: the next
// one has it too, and goes on with the rest of the list.
func TestWhatHasWonHereIsInEveryLadder(t *testing.T) {
	list := ladderOf("ru")
	l := newLab(t, broken, patient)
	win(l.mem, target{name: "opened.example.net"}, 1, list[0], srcNone)
	for i := range 2 {
		if got, want := l.noWay("blocked.example.org"), append([]int{1, list[0]}, list[1+3*i:4+3*i]...); !slices.Equal(got, want) {
			t.Fatalf("ladder %d started %v, want %v", i+1, got, want)
		}
		l.mem.SetNetwork("lab")
	}
	l.s.setAnswer(only(list[0], 0, tlsAnswer))
	if res, err, _ := l.open(ctx, "blocked.example.org"); err != nil || res.Strategy != list[0] {
		t.Errorf("strategy %d, %v", res.Strategy, err)
	}
}

// A strategy that wins on another name between two ladders changes the order of the list. What the first ladder of this
// name has not tried still comes first in the second: nothing is jumped over.
func TestAWinElsewhereDoesNotMakeALadderJump(t *testing.T) {
	list := ladderOf("ru")
	for _, c := range []struct {
		what          string
		before, after int // what has won on other names before the first ladder, and between the two; 0: nothing
	}{
		{"the first win here", 0, list[0]},
		{"a win of one that is not tried yet", list[0], list[4]},
		{"a win of one that is", list[0], list[1]},
	} {
		l := newLab(t, broken, patient)
		if c.before != 0 {
			win(l.mem, target{name: "a.example.net"}, 1, c.before, srcNone)
		}
		first := l.noWay("blocked.example.org")
		win(l.mem, target{name: "b.example.net"}, 1, c.after, srcNone)
		l.mem.SetNetwork("lab")
		second := l.noWay("blocked.example.org")
		var left []int // the head of what the first did not try
		for _, s := range list {
			if !slices.Contains(first, s) {
				left = append(left, s)
			}
		}
		if want := append([]int{1, list[0]}, left[:3]...); !slices.Equal(second, want) {
			t.Errorf("%s: %v, then %v, want %v", c.what, first, second, want)
		}
	}
}

// Where a ladder has one place beside the ordinary connection, what has won here takes its turn like the others.
func TestAShortLadderStillGoesThroughTheList(t *testing.T) {
	list := ladderOf("ru")
	short := patient
	short.MaxAttempts = 2
	l := newLab(t, broken, short)
	win(l.mem, target{name: "opened.example.net"}, 1, list[0], srcNone)
	for i := range 3 {
		if got, want := l.noWay("blocked.example.org"), []int{1, list[i]}; !slices.Equal(got, want) {
			t.Fatalf("ladder %d started %v, want %v", i+1, got, want)
		}
		l.mem.SetNetwork("lab")
	}
}

// After another network, and after a time with none, a name starts from the best of the list again.
func TestAnotherNetworkStartsTheListFromTheHead(t *testing.T) {
	want := append([]int{1}, ladderOf("ru")[:4]...)
	for _, between := range []string{"other", ""} {
		l := newLab(t, broken, patient)
		l.noWay("blocked.example.org")
		l.mem.SetNetwork(between)
		l.mem.SetNetwork("lab")
		if len(l.mem.cur.names) != 0 {
			t.Errorf("%q in between: %d records left", between, len(l.mem.cur.names))
		}
		if got := l.noWay("blocked.example.org"); !slices.Equal(got, want) {
			t.Errorf("%q in between: started %v, want %v", between, got, want)
		}
	}
}

// An answer ends the count, the quick answer of the ordinary connection too, when nothing but the count was left of the
// name: blocked again later, it starts from the head.
func TestAnAnswerStartsTheListFromTheHead(t *testing.T) {
	want := append([]int{1}, ladderOf("ru")[:4]...)
	for _, told := range []bool{false, true} {
		l := newLab(t, broken, patient)
		l.noWay("blocked.example.org")
		if told {
			l.mem.SetNetwork("lab")
		}
		l.s.setAnswer(only(1, 0, tlsAnswer))
		if res, err, _ := l.open(ctx, "blocked.example.org"); err != nil || res.Strategy != 1 {
			t.Fatalf("strategy %d, %v", res.Strategy, err)
		}
		l.s.setAnswer(broken)
		if got := l.noWay("blocked.example.org"); !slices.Equal(got, want) {
			t.Errorf("network told again %v: started %v, want %v", told, got, want)
		}
	}
}
