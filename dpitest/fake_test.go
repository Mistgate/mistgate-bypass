package dpitest

import (
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/mistgate/mistgate-bypass/dpi"
)

// every is the strategies 1-28: the Ladder, and those the embedded set adds to it.
func every(t *testing.T) []dpi.Strategy {
	t.Helper()
	b, err := os.ReadFile("../sets/bypass.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Strategies map[string]string `json:"strategies"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	l := dpi.Ladder()
	for n, last := len(l)+1, len(l)+len(file.Strategies); n <= last; n++ {
		spec, ok := file.Strategies[strconv.Itoa(n)]
		s, err := dpi.NewStrategy(n, strconv.Itoa(n), spec, dpi.DefaultSeed)
		if !ok || err != nil {
			t.Fatalf("strategy %d of the set: %v %v", n, ok, err)
		}
		l = append(l, s)
	}
	if len(l) < 28 {
		t.Fatalf("%d strategies", len(l))
	}
	return l
}

// A filter that decides on the first ClientHello it sees lets none of the strategies 1-28 through: whatever they
// cut, what it puts together is the real one. A decoy that it sees and the server does not gets through. A block on
// the address holds against the decoy too.
func TestFirstHelloNeedsAFake(t *testing.T) {
	upstream := server(t)
	f := New(t, upstream, FirstHello(blocked), Reset)
	byAddress := New(t, upstream, NameByAddress(blocked), Reset)
	want := func(f *Filter, s dpi.Strategy, big bool, out Outcome) {
		t.Helper()
		got, err := f.Try(s, hello(blocked, big))
		if err != nil || got != out {
			t.Errorf("%d %s, big hello %v: %s %v, want %s", s.Num, s.Spec(), big, got, err, out)
		}
	}
	for _, big := range []bool{false, true} {
		for _, s := range every(t) {
			want(f, s, big, Resetted)
		}
		for i, spec := range []string{"fake:" + allowed + ",4", "fake:stun,4", "rec:m; fake:" + allowed + ",4"} {
			s, err := dpi.NewStrategy(101+i, spec, spec, dpi.DefaultSeed)
			if err != nil {
				t.Fatal(err)
			}
			want(f, s, big, Opened)
			want(byAddress, s, big, Resetted)
		}
	}
}

// What a flight with a decoy is to the filter and to the server.
func TestFlightOfAFake(t *testing.T) {
	fl := flightOf(dpi.Plan{{Data: []byte("real"), Fake: []byte("fake"), TTL: 4}, {Data: []byte("-tail")}})
	var sent []string
	for _, s := range fl.Segments {
		sent = append(sent, string(s.Data))
	}
	if !slices.Equal(sent, []string{"fake", "-tail", "real"}) {
		t.Errorf("sent %q", sent)
	}
	if got := string(fl.stream(OutOfBand)); got != "fake-tail" {
		t.Errorf("the filter reads %q", got)
	}
	if got := string(fl.server(OutOfBand)); got != "real-tail" {
		t.Errorf("the server reads %q", got)
	}
}
