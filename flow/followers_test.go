package flow

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Tests of the flows that come to a name while a ladder for it is running, or find no room for a ladder.

// Over MaxLadders a flow keeps its own connection, and looks for room again every T: a ladder that has just ended
// gives it room long before its own budget is gone.
func TestFlowWithNoRoomJoinsWhenRoomIsFree(t *testing.T) {
	l := newLab(t, exceptPlain(0, tlsAnswer), Timing{Budget: 1200 * time.Millisecond, MaxLadders: 1})
	var wg sync.WaitGroup
	for _, name := range []string{"a.example.org", "b.example.org"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err, took := l.open(ctx, name)
			if err != nil || res.Strategy == 1 || took > 700*time.Millisecond {
				t.Errorf("%s: strategy %d, %v after %v", name, res.Strategy, err, took)
			}
		}()
	}
	wg.Wait()
}

// A follower whose leader found nothing is not sent away with it: its own connection is its own, and is waited for
// to the end of its own budget. Here the leader's ladder is over at 2 s, the follower comes at 1.5 s, and its ordinary
// connection answers when the leader has gone.
func TestFollowerKeepsItsConnectionWhenTheLadderFindsNothing(t *testing.T) {
	var plains atomic.Int32
	gone := make(chan struct{})
	l := newLab(t, func(n int) (time.Duration, []byte) {
		if n == 1 && plains.Add(1) == 2 { // the follower's
			<-gone
			return 0, tlsAnswer
		}
		return 0, nil
	}, Timing{Budget: 2 * time.Second, MaxAttempts: 2})
	leader := make(chan error, 1)
	go func() {
		_, err, _ := l.open(ctx, "rr1.googlevideo.com")
		leader <- err
		close(gone)
	}()
	time.Sleep(1500 * time.Millisecond)
	res, err, took := l.open(ctx, "rr2.googlevideo.com")
	if err != nil || res.Strategy != 1 {
		t.Errorf("follower: strategy %d, %v after %v", res.Strategy, err, took)
	}
	if err := <-leader; !errors.Is(err, ErrNoWay) {
		t.Errorf("leader: %v", err)
	}
}

// The leader's context ends in the middle of its ladder: a follower, which has a context of its own, does not wait
// out its budget for a ladder that is not there any more. It leads one. The first strategy is silent for the leader,
// and opens for the follower.
func TestFollowerLeadsWhenTheLeaderIsCancelled(t *testing.T) {
	const first = 16 // of the list for this part
	var once sync.Once
	leading := make(chan struct{})
	l := newLab(t, func(n int) (d time.Duration, data []byte) {
		if n == first {
			data = tlsAnswer
			once.Do(func() { data = nil; close(leading) })
		}
		return 0, data
	}, Timing{Budget: 2 * time.Second})
	lctx, cancel := context.WithCancel(ctx)
	defer cancel()
	leader := make(chan error, 1)
	go func() {
		_, err, _ := l.open(lctx, "rr1.googlevideo.com")
		leader <- err
	}()
	<-leading
	time.AfterFunc(400*time.Millisecond, cancel) // the follower has begun to wait for the ladder at T, 100 ms
	res, err, took := l.open(ctx, "rr2.googlevideo.com")
	if err != nil || res.Strategy != first {
		t.Errorf("follower: strategy %d, %v after %v", res.Strategy, err, took)
	}
	if err := <-leader; !errors.Is(err, context.Canceled) {
		t.Errorf("leader: %v", err)
	}
}

// Connections to one name that all find the strategy of its part worse than the ordinary connection are one
// observation, the leader's, and not as many as there are connections: three of them do not make the part forgotten.
func TestFollowersDoNotCountAgainstAStrategy(t *testing.T) {
	m := OpenMemory("", newClock().Now)
	m.SetNetwork("t")
	win(m, target{name: "a.googlevideo.com", part: partVideo}, 1, 6, srcNone)
	for _, name := range []string{"b", "c", "d"} {
		tg := target{name: name + ".googlevideo.com", part: partVideo}
		nm, _ := m.plan(tg)
		ch := m.record(nm, verdict{t: tg, first: 6, src: srcPart, winner: 1, ladder: true, follower: true})
		if ch.broken != 0 {
			t.Fatalf("%+v", ch)
		}
		if _, h := m.plan(tg); h.first != 1 { // the name itself is remembered as it is
			t.Errorf("%s: %+v", name, h)
		}
	}
	if p := m.Parts(); len(p) != 1 || p[0].Strategy != 6 || m.cur.harms[6] != 0 {
		t.Errorf("parts %+v, harms %v", p, m.cur.harms)
	}
}
