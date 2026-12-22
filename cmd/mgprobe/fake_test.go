package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/mistgate/mistgate-bypass/dpi"
)

// matrixReport is a report where the given hosts fail plain in the given way and every other host opens.
func matrixReport(failing map[string]string, opened ...string) *Report {
	rep := &Report{}
	for _, s := range services {
		for _, h := range s.Hosts {
			o := outOK
			if f := failing[h]; f != "" {
				o = f
			}
			rep.TLS = append(rep.TLS, TLSResult{Host: h, Face: "chrome", Strategy: "plain", Outcome: o, Attempts: []string{o, o}})
		}
	}
	for _, h := range opened {
		rep.TLS = append(rep.TLS, TLSResult{Host: h, Face: "chrome", Strategy: "split1", Outcome: outOK})
	}
	return rep
}

func hostNames(hs []fakeHost) (s []string) {
	for _, h := range hs {
		s = append(s, h.host)
	}
	return s
}

func TestFakeHosts(t *testing.T) {
	// nothing is blocked: the control alone
	hs := fakeHosts(matrixReport(nil), fakeLimit, fakeControls, fakeBlocked)
	if len(hs) != 1 || !hs[0].control || hs[0].host != "www.wikipedia.org" || hs[0].quota != 18 {
		t.Fatalf("%+v", hs)
	}
	// an address that accepts no connection is nothing for a decoy; one host of each service, the one that nothing
	// opened and that had every strategy first
	rep := matrixReport(map[string]string{"i.ytimg.com": outSilence, "www.youtube.com": outSilence, "redirector.googlevideo.com": outReset,
		"discord.com": outConnTimeout, "gateway.discord.gg": outReset, "t.me": outReset}, "www.youtube.com")
	hs = fakeHosts(rep, fakeLimit, fakeControls, fakeBlocked)
	if got := strings.Join(hostNames(hs), " "); got != "www.wikipedia.org redirector.googlevideo.com gateway.discord.gg" {
		t.Fatalf("%s", got)
	}
	total := 0
	for _, h := range hs {
		total += h.quota
	}
	if total != fakeLimit || hs[1].quota != fakeQuota || hs[1].plain != outReset {
		t.Fatalf("%+v", hs)
	}
	// the mobile profile: one blocked host, two connections for the control
	if m := fakeHosts(rep, 20, 2, 1); len(m) != 2 || m[0].quota != 2 || m[1].quota != 18 {
		t.Fatalf("%+v", m)
	}
	// one blocked host and no control: it gets everything
	rep = matrixReport(map[string]string{"www.wikipedia.org": outReset, "www.microsoft.com": outReset, "ya.ru": outReset, "t.me": outReset})
	if hs = fakeHosts(rep, fakeLimit, fakeControls, fakeBlocked); len(hs) != 1 || hs[0].host != "t.me" || hs[0].quota != fakeQuota {
		t.Fatalf("%+v", hs)
	}
}

// script answers a fake attempt from the outcome of its way, "" being silence.
type script struct {
	calls []string
	out   func(w fakeWay, wait, call int) string
}

// tries answers a decoy way from the script, and the two connections without a decoy with silence.
func (s *script) tries() fakeTries {
	other := func(name string) func() TLSResult {
		return func() TLSResult {
			s.calls = append(s.calls, name)
			return TLSResult{Strategy: name, Outcome: outSilence}
		}
	}
	return fakeTries{fake: s.try, plain: other("plain"), best: other("split1")}
}

func (s *script) try(w fakeWay, wait int) TLSResult {
	s.calls = append(s.calls, w.spec())
	return TLSResult{Outcome: s.out(w, wait, len(s.calls))}
}

func TestFakeRun(t *testing.T) {
	ctx := context.Background()
	// TTL 2 does nothing, sferum on TTL 4 opens, TTL 8 reaches the server (as an alert)
	s := &script{out: func(w fakeWay, _, _ int) string {
		switch {
		case w.TTL == 8:
			return outAlert
		case w.TTL == 4 && w.Name == "sferum.ru":
			return outOK
		}
		return outSilence
	}}
	res := fakeRun(ctx, fakeHost{host: "h", quota: fakeQuota, plain: outSilence}, s.tries())
	if len(s.calls) != fakeQuota {
		t.Fatalf("%d calls: %v", len(s.calls), s.calls)
	}
	// stun at TTL 8 is not made; the winner is proved at once, between ordinary connections
	var stun8 *FakeResult
	for i := range res {
		if res[i].Strategy == "fake:stun,8" {
			stun8 = &res[i]
		}
		if res[i].Strategy == "fake:sferum.ru,8" && res[i].Outcome != outFakeReached {
			t.Errorf("%+v", res[i])
		}
	}
	if stun8 == nil || !stun8.NoEvidence || stun8.Outcome != outSkipped || len(res) != fakeQuota+1 {
		t.Fatalf("%d rows, %+v", len(res), stun8)
	}
	const way = "fake:sferum.ru,4"
	if got, want := strings.Join(s.calls[3:13], " "), strings.Join([]string{way, way, "plain", way, "plain", way, "plain", way, way, "split1"}, " "); got != want {
		t.Fatalf("the proof: %v", s.calls)
	}
	if res[len(res)-1].WaitMs != fakeSlowMs || res[0].WaitMs != fakeWaitMs {
		t.Errorf("waits: %+v", res)
	}

	// a way that opens only with the longer wait is repeated with it
	s = &script{out: func(w fakeWay, wait, _ int) string {
		if w.Name == "google.com" && w.TTL == 2 && wait == fakeSlowMs {
			return outOK
		}
		return outReset
	}}
	res = fakeRun(ctx, fakeHost{host: "h", quota: 30, plain: outReset}, s.tries())
	n := 0
	for _, r := range res {
		if r.Strategy == "fake:google.com,2" && r.Outcome == outOK && r.WaitMs == fakeSlowMs {
			n++
		}
	}
	if n != 1+fakeRepeats || len(s.calls) != 9+9+fakeRepeats+fakePlains+1 {
		t.Errorf("%d successes of %d calls", n, len(s.calls))
	}

	// a control host is not repeated; an alert where plain also got one is not the decoy's
	s = &script{out: func(fakeWay, int, int) string { return outOK }}
	if fakeRun(ctx, fakeHost{host: "h", control: true, quota: 10}, s.tries()); len(s.calls) != 9 {
		t.Errorf("control: %d calls", len(s.calls))
	}
	s = &script{out: func(fakeWay, int, int) string { return outAlert }}
	if res = fakeRun(ctx, fakeHost{host: "h", quota: 9, plain: outAlert}, s.tries()); res[0].Outcome != outAlert {
		t.Errorf("%+v", res[0])
	}

	// out of time: nothing more is made
	gone, cancel := context.WithCancel(ctx)
	cancel()
	s = &script{out: func(fakeWay, int, int) string { return outOK }}
	if res = fakeRun(gone, fakeHost{host: "h", quota: 15}, s.tries()); len(s.calls) != 0 || len(res) != 9 || res[0].Outcome != outSkipped {
		t.Errorf("%d calls, %d rows", len(s.calls), len(res))
	}
}

func TestFakeLine(t *testing.T) {
	rep := matrixReport(map[string]string{"discord.com": outSilence})
	// The proof: the first way that opened, five times between three ordinary connections, then the ladder's best.
	proof := func(opened, fakes, plains int, plain, ladder string) []FakeResult {
		row := func(way, outcome string) FakeResult {
			return FakeResult{TLSResult: TLSResult{Host: "discord.com", Strategy: way, Outcome: outcome}}
		}
		res := []FakeResult{row("fake:sferum.ru,4", outOK)}
		for i := range fakes {
			r := row("fake:sferum.ru,4", outSilence)
			if i < opened {
				r.Outcome = outOK
			}
			r.Proof = true
			res = append(res, r)
		}
		for range plains {
			res = append(res, row("plain", plain))
		}
		best := row("split1", ladder)
		best.Ladder = true
		return append(res, best)
	}
	for _, c := range []struct {
		name    string
		results []FakeResult
		want    string
	}{
		{"three of five", proof(3, 5, 3, outSilence, outSilence), "ДА: discord.com (fake:sferum.ru,4, открылось 3 из 5, без подделки между ними 0 из 3)"},
		{"two of five", proof(2, 5, 3, outSilence, outSilence), "открылось только 2 из 5"},
		{"plain opened too", proof(5, 5, 3, outOK, outSilence), "без подделки он тоже открывался"},
		{"the ladder opened too", proof(5, 5, 3, outSilence, outOK), "без подделки он тоже открывался"},
		{"cut short", proof(3, 3, 2, outSilence, outSilence), "перепроверить до конца не успели"},
		{"all five", proof(5, 5, 3, outSilence, outSilence), "ДА: "},
	} {
		rep.Fake = FakeReport{Supported: true, Adapter: "Ethernet", Connections: 3, Results: c.results}
		l := fakeLine(rep)
		if !strings.Contains(l, c.want) || strings.Contains(l, "ДА:") != strings.HasPrefix(c.want, "ДА:") {
			t.Errorf("%s: %q lacks %q", c.name, l, c.want)
		}
	}
	// only plain was tried on the host in this report, and the line says so
	if l := fakeLine(rep); !strings.Contains(l, "проверено только") {
		t.Error(l)
	}
	text := render(rep)
	for _, want := range []string{"=== Поддельный первый пакет", "через: Ethernet", "чего не открыл ни один из способов 1-28: ДА"} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	rep.Fake.Unusable = true
	if l := fakeLine(rep); !strings.Contains(l, "непригоден") {
		t.Error(l)
	}
	rep.TLS = append(rep.TLS, TLSResult{Host: "discord.com", Face: "chrome", Strategy: "split1", Outcome: outOK})
	if l := fakeLine(rep); !strings.Contains(l, "открывались и способами") {
		t.Error(l)
	}
	rep.Fake.Results = nil
	if l := fakeLine(rep); !strings.Contains(l, "не на чем") {
		t.Error(l)
	}

	// without the primitive: no section, a line that says why, and the JSON says so
	p := testProber(443, nil)
	p.canFake = false
	rep.Fake = p.fakeSection(context.Background(), rep, nil)
	text = render(rep)
	if strings.Contains(text, "=== Поддельный") || !strings.Contains(text, "не проверялся: приём есть только на Windows") {
		t.Error("a system without the fake")
	}
	if j, _ := json.Marshal(rep.Fake); !strings.Contains(string(j), `"supported":false`) {
		t.Errorf("%s", j)
	}
}

func TestAdapterKind(t *testing.T) {
	for want, types := range map[string][]int{"Ethernet": {6}, "Wi-Fi": {71}, "mobile": {243}, "virtual": {6, 53}, "other": {23}, "unknown": nil} {
		var e Environment
		for _, ty := range types {
			e.Routes = append(e.Routes, newIfType(ty))
		}
		if got := adapterKind(e); got != want {
			t.Errorf("%v: %s, want %s", types, got, want)
		}
	}
}

// Against a local server the decoy always arrives: every hello fake must be told apart as "reached", whether the
// send notices it or the server's alert does, and stun is then left out.
func TestFakeReachesLocalServer(t *testing.T) {
	if !dpi.CanFake {
		t.Skip("no fake on this system")
	}
	// The server drains before it closes: a close over unread bytes is a reset, and Windows then drops the alert that
	// was already on its way, which made this test fail now and then.
	port := rawServer(t, func(c net.Conn) {
		defer c.Close()
		tls.Server(c, &tls.Config{}).Handshake() // no certificate: an alert answers any hello, poisoned or not
		c.(*net.TCPConn).CloseWrite()
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		io.Copy(io.Discard, c)
	})
	p := testProber(port, nil)
	res := fakeRun(context.Background(), fakeHost{host: testHost, quota: 18, plain: outSilence},
		p.fakeTry(context.Background(), testHost, loopback, p.ladder[1]))
	if len(res) != 9 {
		for _, r := range res {
			t.Log(r.Strategy, r.Outcome, r.Detail)
		}
		t.Fatalf("%d rows", len(res))
	}
	for i, r := range res {
		stun := i%3 == 2
		if stun != r.NoEvidence || !stun && r.Outcome != outFakeReached {
			t.Errorf("%s: %s %s", r.Strategy, r.Outcome, r.Detail)
		}
	}
}
