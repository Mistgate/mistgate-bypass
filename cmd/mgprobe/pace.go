package main

import (
	"context"
	"net/netip"
	"strings"
	"time"
)

// What keeps a run from hurting the line it measures, and from believing a run that measured nothing: the pause
// between attempts to one address, the lighter profile for a mobile connection, a watch on a site that must work
// and a look at the clock, for a computer that slept.

const (
	homeGap    = time.Second      // between two attempts to one address
	mobileGap  = 3 * time.Second  // the same on a mobile line, and on one the person did not name
	againEvery = 10               // attempts of the matrix between two ordinary connections of a host
	watchEvery = 20 * time.Second // between two looks at a site that must work
	recheck    = 3 * time.Second  // after a look that failed, before the next one
	sleepJump  = 5 * time.Second  // the wall clock moving this far between two looks: the computer slept
)

// gentle is the profile of a mobile connection, and of one the person did not name: a shorter list on one face, a
// longer pause and few hosts at a time.
func (p *prober) gentle() {
	p.gap, p.together, p.faces = mobileGap, 3, faces[:1]
	p.tiers = map[string]tier{"www.youtube.com": tierFull, "discord.com": tierFull}
	p.lead = p.lead[:min(2, len(p.lead))]
	p.stallHosts, p.stallTogether = 1, 1
	p.fakeLimit, p.fakeControls, p.fakeBlocked = 20, 2, 1
}

// since is the time from the start of the run in milliseconds.
func (p *prober) since() int64 { return time.Since(p.t0).Milliseconds() }

// over says the time of ctx is up, whether or not the context has noticed yet: a dial can fail on the deadline a
// moment before the context does.
func over(ctx context.Context) bool {
	d, ok := ctx.Deadline()
	return ctx.Err() != nil || ok && !time.Now().Before(d)
}

// turn holds the caller until key, a protocol and an address, may be tried again, the gap after the attempt before
// it, and counts the attempt. False: the run ended first.
func (p *prober) turn(ctx context.Context, key string) bool {
	p.mu.Lock()
	at := time.Now()
	if n := p.next[key]; n.After(at) {
		at = n
	}
	p.next[key] = at.Add(p.gap)
	p.mu.Unlock()
	select {
	case <-ctx.Done():
		return false
	case <-time.After(time.Until(at)):
	}
	if over(ctx) {
		return false
	}
	p.mu.Lock()
	p.dials[key]++
	p.mu.Unlock()
	return true
}

// Dials is how hard the run pushed the line.
type Dials struct {
	TCP     int   `json:"tcp"`
	QUIC    int   `json:"quic"`
	Busiest int   `json:"tcp_to_one_address_max"`
	GapMs   int64 `json:"gap_ms"` // the least time between two attempts to one address
}

func (p *prober) dialled() Dials {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := Dials{GapMs: p.gap.Milliseconds()}
	for k, n := range p.dials {
		if strings.HasPrefix(k, "tcp/") {
			d.TCP += n
			d.Busiest = max(d.Busiest, n)
		} else {
			d.QUIC += n
		}
	}
	return d
}

// Interruption is what ended a run before its end.
type Interruption struct {
	Slept  bool  `json:"slept,omitempty"` // otherwise the line stopped answering
	Second int   `json:"second"`          // of the run
	fromMs int64 // what failed from here on says nothing
}

func (p *prober) interrupt(slept bool, fromMs int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cut == nil || slept { // a sleep looks like a lost line too
		p.cut = &Interruption{Slept: slept, Second: int(fromMs / 1000), fromMs: fromMs}
	}
}

// watchClock compares the wall clock every tick until done is closed. A jump means the computer slept: every
// attempt that was on at that time failed for that reason, and the run ends.
func (p *prober) watchClock(done <-chan struct{}, stop context.CancelFunc) {
	t := time.NewTicker(p.tick)
	defer t.Stop()
	last := p.clock()
	for ended := false; !ended; {
		select {
		case <-done:
			ended = true // one more look: the run's own deadline may have passed during the sleep
		case <-t.C:
		}
		now := p.clock()
		if now.Sub(last) > sleepJump {
			p.interrupt(true, last.Sub(p.t0.Round(0)).Milliseconds())
			stop()
			return
		}
		last = now
	}
}

// watchLine looks, until ctx ends, whether a site that must work still opens. Three failures in a row after a
// success mean the line itself went away and not a moment of bad Wi-Fi, and everything further would be written down
// as blocked: the run ends.
func (p *prober) watchLine(ctx context.Context, stop context.CancelFunc, addrs map[string][]netip.Addr) {
	worked, fails, good := false, 0, int64(0)
	for !over(ctx) {
		at := p.since()
		up := p.lineUp(ctx, addrs)
		switch {
		case over(ctx):
			return
		case up:
			worked, fails, good = true, 0, at
		case worked:
			if fails++; fails >= 3 {
				p.interrupt(false, good)
				stop()
				return
			}
		}
		wait := p.watchEvery
		if fails > 0 {
			wait = p.recheck // every attempt into a line that is gone, or limited, is one too many
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// lineUp opens the watched hosts in turn, as they are, until one answers.
func (p *prober) lineUp(ctx context.Context, addrs map[string][]netip.Addr) bool {
	for _, h := range p.watched {
		if len(addrs[h]) == 0 {
			continue
		}
		r := p.fetch(ctx, fetchReq{Host: h, Path: "/", IPs: addrs[h], Face: faces[0], Strat: p.ladder[0],
			Limit: 1, Total: p.quiet, Idle: p.quiet, Partial: true})
		if r.Outcome == outOK {
			return true
		}
	}
	return false
}

// voidAfter turns what failed from fromMs on into "not measured": no filter of the provider failed it.
func voidAfter(rep *Report, fromMs int64) {
	const why = "the run was interrupted"
	void := func(at int64, outcome, detail *string) {
		if at >= fromMs && *outcome != outOK && *outcome != outNoAddr {
			*outcome, *detail = outSkipped, why
		}
	}
	for i := range rep.TLS {
		void(rep.TLS[i].AtMs, &rep.TLS[i].Outcome, &rep.TLS[i].Detail)
	}
	for i := range rep.VoiceTLS {
		void(rep.VoiceTLS[i].AtMs, &rep.VoiceTLS[i].Outcome, &rep.VoiceTLS[i].Detail)
	}
	for i := range rep.Speed {
		void(rep.Speed[i].AtMs, &rep.Speed[i].Outcome, &rep.Speed[i].Detail)
	}
	for i := range rep.Big {
		r := &rep.Big[i]
		if r.AtMs >= fromMs && r.Outcome == outOK && r.End != "limit" && r.End != "eof" {
			r.Outcome, r.Detail, r.Freeze = outSkipped, why, false // it began, and the line went away under it
		}
		void(r.AtMs, &r.Outcome, &r.Detail)
	}
	for i := range rep.QUIC {
		void(rep.QUIC[i].AtMs, &rep.QUIC[i].Outcome, &rep.QUIC[i].Detail)
	}
	for i := range rep.MTProto {
		void(rep.MTProto[i].AtMs, &rep.MTProto[i].Outcome, &rep.MTProto[i].Detail)
	}
	for i := range rep.Fake.Results {
		r := &rep.Fake.Results[i]
		void(r.AtMs, &r.Outcome, &r.Detail)
	}
	for i := range rep.Voice.Targets {
		t := &rep.Voice.Targets[i]
		if n := len(t.Ways); t.Verdict == "closed" && n > 0 && t.Ways[n-1].AtMs >= fromMs {
			t.Verdict = "skipped"
		}
	}
	rep.Stall = StallReport{Frozen: rep.Stall.Frozen, Cut: true}
	rep.Voice.Hold = nil // a flow held over the interruption would read as cut by a filter
}
