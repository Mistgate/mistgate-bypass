package flow

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/mistgate/mistgate-bypass/sets"
)

// Tests of where a ladder starts in the list of the set: after the ladders before it that found nothing, for as long as
// the network is the same one.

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

// Every strategy of the lists that people really get is tried within as many ladders as the list needs, and with a
// remembered strategy too, fresh or stale, that has stopped working: it and the ordinary connection leave a ladder room
// for three of the list and not four.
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
		for _, memory := range []string{"nothing", "fresh", "stale"} {
			t.Run(c.list+", "+memory+" remembered", func(t *testing.T) {
				l := newLab(t, broken, Timing{Budget: 20 * time.Second}, func(cfg *Config) { cfg.Country = func() string { return c.country } })
				room := 4
				if memory != "nothing" {
					room = 3
					win(l.mem, tg, 1, cands[0].Num, srcNone)
				}
				if memory == "stale" {
					l.clk.Advance(freshFor + time.Hour)
				}
				var tried []int
				for range (len(cands) + room - 1) / room {
					tried = append(tried, l.noWay(c.name)...)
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
// starts where the last one stopped, or the ones after the fourth would never be tried.
func TestTheSameNetworkToldAgainKeepsThePlaceInTheList(t *testing.T) {
	list := ladderOf("ru")
	l := newLab(t, broken, Timing{Budget: 20 * time.Second})
	for i := range 3 {
		if got, want := l.noWay("blocked.example.org"), append([]int{1}, list[4*i:4*i+4]...); !slices.Equal(got, want) {
			t.Fatalf("ladder %d started %v, want %v", i+1, got, want)
		}
		l.mem.SetNetwork("lab")
	}
}

// After another network, and after a time with none, a name starts from the best of the list again.
func TestAnotherNetworkStartsTheListFromTheHead(t *testing.T) {
	want := append([]int{1}, ladderOf("ru")[:4]...)
	for _, between := range []string{"other", ""} {
		l := newLab(t, broken, Timing{Budget: 20 * time.Second})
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
		l := newLab(t, broken, Timing{Budget: 20 * time.Second})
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
