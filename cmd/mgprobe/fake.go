package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mistgate/mistgate-bypass/dpi"
)

// The experiment with the decoy ClientHello (the "fake" spec of package dpi, Windows only): does it open anything
// that no strategy of the ladder and the set opens? Its strategies are used here and nowhere else.

const (
	fakeLimit    = 46 // connections a run may add for this
	fakeQuota    = 18 // of them for one blocked host: every way once, then the proof
	fakeRepeats  = 5  // of a way that opened
	fakePlains   = 3  // ordinary connections between the repeats of the proof
	fakeNeeded   = 3  // of fakeRepeats must open for the answer yes
	fakeWaitMs   = 5  // how long the decoy is given to leave
	fakeSlowMs   = 15 // once more for a way that failed: a slow card or a Wi-Fi may read the decoy late
	fakeBlocked  = 2  // hosts that plain did not open
	fakeControls = 10 // of fakeLimit for the control host, when there are blocked hosts too
	fakeTime     = 75 * time.Second
)

var (
	fakeNames = []string{"sferum.ru", "google.com", "stun"} // stun last: see fakeRun
	fakeTTLs  = []int{2, 4, 8}
)

type fakeWay struct {
	Name string
	TTL  int
}

func (w fakeWay) spec() string { return fmt.Sprintf("fake:%s,%d", w.Name, w.TTL) }

// FakeResult is one connection with a decoy; Strategy is the spec.
type FakeResult struct {
	TLSResult
	WaitMs     int  `json:"wait_ms"`
	Control    bool `json:"control,omitempty"`     // a host that opens by itself
	Proof      bool `json:"proof,omitempty"`       // a repeat of the first way that opened, between ordinary connections
	Ladder     bool `json:"ladder,omitempty"`      // the best strategy of the run, asked once beside the decoy
	NoEvidence bool `json:"no_evidence,omitempty"` // a stun decoy on a TTL that reaches the server: not made
}

// FakeReport is the section; without Supported there is nothing in it but the reason.
type FakeReport struct {
	Supported   bool         `json:"supported"`
	Why         string       `json:"why,omitempty"`
	Adapter     string       `json:"adapter,omitempty"` // Ethernet, Wi-Fi, mobile, virtual or other
	Unusable    bool         `json:"unusable,omitempty"`
	Connections int          `json:"connections"`
	Results     []FakeResult `json:"results,omitempty"`
}

// adapterKind is the kind of the adapter the connections leave through, never its name.
func adapterKind(e Environment) string {
	kind := "unknown"
	for _, r := range e.Routes {
		switch r.Type {
		case 53, 131:
			return "virtual"
		case 6:
			kind = "Ethernet"
		case 71:
			kind = "Wi-Fi"
		case 243, 244:
			kind = "mobile"
		default:
			kind = "other"
		}
	}
	return kind
}

// fakeHost is a host of the experiment and how many connections it may get.
type fakeHost struct {
	host    string
	control bool
	quota   int
	plain   string // the outcome of the ordinary connection
}

// fakeHosts picks one control host that opens by itself and up to blocked that plain did not open although their
// address accepts connections. Among those it prefers one nothing has opened, one that got every strategy (so that
// "no strategy opened it" says the most) and another service than the first.
func fakeHosts(rep *Report, limit, controls, blocked int) []fakeHost {
	plain := map[string]TLSResult{}
	for _, r := range rep.TLS {
		if r.Strategy == "plain" && r.Face == faces[0].Name && !r.Again {
			plain[r.Host] = r
		}
	}
	var out []fakeHost
	for _, h := range services[0].Hosts {
		if r := plain[h]; r.Outcome == outOK && !slices.ContainsFunc(r.Attempts, func(o string) bool { return o != outOK }) {
			out = append(out, fakeHost{host: h, control: true, plain: r.Outcome})
			break
		}
	}

	type candidate struct {
		host    string
		service string
		rank    int
	}
	var cs []candidate
	for _, s := range services[1:] {
		for _, h := range s.Hosts {
			switch o := plain[h].Outcome; {
			case o == "" || o == outOK || o == outSkipped || o == outNoAddr || connectFail(o):
				continue // nothing for a decoy to do
			}
			c := candidate{h, s.Name, 0}
			if len(collect(rep, h).order) > 0 {
				c.rank += 2
			}
			if hostTiers[h] != tierFull {
				c.rank++
			}
			cs = append(cs, c)
		}
	}
	slices.SortStableFunc(cs, func(a, b candidate) int { return a.rank - b.rank })
	var chosen []candidate
	for _, distinct := range []bool{true, false} {
		for _, c := range cs {
			taken := slices.ContainsFunc(chosen, func(o candidate) bool { return o.host == c.host || distinct && o.service == c.service })
			if len(chosen) < blocked && !taken {
				chosen = append(chosen, c)
			}
		}
	}

	rest := limit
	if len(out) > 0 {
		out[0].quota = min(controls, limit)
		if len(chosen) == 0 {
			out[0].quota = min(2*len(fakeNames)*len(fakeTTLs), limit)
		}
		rest -= out[0].quota
	}
	for _, c := range chosen {
		out = append(out, fakeHost{host: c.host, quota: min(fakeQuota, rest/len(chosen)), plain: plain[c.host].Outcome})
	}
	return out
}

// fakeTries are the connections of the experiment to one host: with a decoy, as it is, and with the strategy of the
// ladder that did best in this run.
type fakeTries struct {
	fake        func(w fakeWay, waitMs int) TLSResult
	plain, best func() TLSResult
}

// fakeRun makes the attempts of one host one after the other. First every way once, TTL by TTL, the hello decoys
// before the stun one: a hello decoy that reaches the server is refused by it and says so, while a stun decoy that
// reaches looks like the work of a filter, so on such a TTL stun is left out. For a blocked host the first way that
// opens is proved at once: five more times with ordinary connections in between, and the best strategy of the ladder
// once, for a filter that has let go on its own would open for anything. The proof is made whatever is left of the
// quota. Then every failure is tried once more with a longer wait, and the other ways that opened are repeated, while
// the quota lasts.
func fakeRun(ctx context.Context, h fakeHost, t fakeTries) (res []FakeResult) {
	used := 0
	reach := map[int]bool{}
	open := func() bool { return used < h.quota && !over(ctx) }
	attempt := func(w fakeWay, wait int) FakeResult {
		r := FakeResult{WaitMs: wait, Control: h.control}
		switch {
		case w.Name == "stun" && reach[w.TTL]:
			r.Outcome, r.Detail, r.NoEvidence = outSkipped, "this TTL reaches the server", true
		case over(ctx):
			r.Outcome, r.Detail = outSkipped, outOfTime
		default:
			used++
			r.TLSResult = t.fake(w, wait)
			// the decoy is poisoned: an alert is the server answering it, where the ordinary connection got none
			if r.Outcome == outAlert && w.Name != "stun" && h.plain != outAlert {
				r.Outcome = outFakeReached
			}
			if r.Outcome == outFakeReached && w.Name != "stun" {
				reach[w.TTL] = true
			}
		}
		r.Host, r.Face, r.Strategy = h.host, faces[0].Name, w.spec()
		return r
	}
	type done struct {
		w    fakeWay
		wait int
	}
	var won, failed []done
	proved := false
	// other is a connection of the proof that carries no decoy.
	other := func(try func() TLSResult, ladder bool) {
		if over(ctx) {
			return
		}
		used++
		r := FakeResult{TLSResult: try(), Ladder: ladder}
		r.Host, r.Face = h.host, faces[0].Name
		res = append(res, r)
	}
	prove := func(d done) {
		if h.control || proved {
			return
		}
		proved = true
		for i := 0; i < fakeRepeats && !over(ctx); i++ {
			r := attempt(d.w, d.wait)
			r.Proof = true
			res = append(res, r)
			if i < fakePlains {
				other(t.plain, false)
			}
		}
		other(t.best, true)
	}
	note := func(w fakeWay, r FakeResult) {
		res = append(res, r)
		switch r.Outcome {
		case outOK:
			won = append(won, done{w, r.WaitMs})
			prove(won[0])
		case outFakeReached, outSkipped:
		default:
			failed = append(failed, done{w, r.WaitMs})
		}
	}
	for _, ttl := range fakeTTLs {
		for _, name := range fakeNames {
			if used < h.quota {
				w := fakeWay{name, ttl}
				note(w, attempt(w, fakeWaitMs))
			}
		}
	}
	first := failed
	for _, f := range first {
		if open() {
			note(f.w, attempt(f.w, fakeSlowMs))
		}
	}
	for i := 1; i < len(won) && !h.control; i++ {
		for j := 0; j < fakeRepeats && open(); j++ {
			res = append(res, attempt(won[i].w, won[i].wait))
		}
	}
	return res
}

// waitFirst is dpi.FirstWrite for a fake with its own wait.
type waitFirst struct {
	net.Conn
	tcp  *net.TCPConn
	s    dpi.Strategy
	wait time.Duration
	done bool
}

func (f *waitFirst) Write(b []byte) (int, error) {
	if f.done {
		return f.Conn.Write(b)
	}
	f.done = true
	plan := f.s.Plan(b)
	for i := range plan {
		if plan[i].Fake != nil {
			plan[i].FakeWait = f.wait
		}
	}
	if err := dpi.Execute(f.tcp, plan); err != nil {
		return 0, err
	}
	return len(b), nil
}

// bestStrategy is the one that opened the most hosts that did not open as they were; the first leading one when
// none did.
func (p *prober) bestStrategy(rep *Report) dpi.Strategy {
	best, most := p.lead[0], 0
	for _, s := range p.ladder[1:] {
		hosts := map[string]bool{}
		for _, r := range rep.TLS {
			if r.Strategy == s.Name && r.Outcome == outOK && !slices.Contains(collect(rep, r.Host).direct, faces[0].Name) {
				hosts[r.Host] = true
			}
		}
		if len(hosts) > most {
			best, most = s, len(hosts)
		}
	}
	return best
}

// fakeTry makes the connections of the experiment to one host; best is the strategy for the last of the proof.
func (p *prober) fakeTry(ctx context.Context, host string, ips []netip.Addr, best dpi.Strategy) fakeTries {
	other := func(s dpi.Strategy) func() TLSResult {
		return func() TLSResult {
			r := p.page(ctx, host, ips, faces[0], s)
			p.logf("fake", "Без подделки: %s, способ %s: %s", host, s.Name, short(r))
			return r
		}
	}
	return fakeTries{
		fake: func(w fakeWay, waitMs int) TLSResult {
			s, err := dpi.NewStrategy(0, w.spec(), w.spec(), probeSeed)
			if err != nil {
				return TLSResult{Outcome: outOther, Detail: err.Error()} // the specs are made of constants
			}
			r := p.fetch(ctx, fetchReq{Host: host, Path: "/", IPs: ips, Face: faces[0], Strat: s, Wait: time.Duration(waitMs) * time.Millisecond,
				Limit: bodyLimit, Total: bodyTime, Idle: p.quiet})
			p.logf("fake", "Поддельный первый пакет: %s, %s, пауза %d мс: %s", host, w.spec(), waitMs, short(r))
			return r
		},
		plain: other(p.ladder[0]),
		best:  other(best),
	}
}

// fakeSection runs the experiment on what the matrix found: the hosts side by side, but those that share an
// address one after the other.
func (p *prober) fakeSection(ctx context.Context, rep *Report, addrs map[string][]netip.Addr) FakeReport {
	if !p.canFake {
		return FakeReport{Why: "приём есть только на Windows"}
	}
	f := FakeReport{Supported: true, Adapter: adapterKind(rep.Environment), Unusable: len(rep.Unusable) > 0}
	ctx, cancel := context.WithTimeout(ctx, fakeTime)
	defer cancel()
	hosts := fakeHosts(rep, p.fakeLimit, p.fakeControls, p.fakeBlocked)
	best := p.bestStrategy(rep)
	byAddr := map[netip.Addr][]int{}
	for i, h := range hosts {
		var a netip.Addr
		if len(addrs[h.host]) > 0 {
			a = addrs[h.host][0]
		}
		byAddr[a] = append(byAddr[a], i)
	}
	res := make([][]FakeResult, len(hosts))
	var wg sync.WaitGroup
	for _, group := range byAddr {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, i := range group {
				res[i] = fakeRun(ctx, hosts[i], p.fakeTry(ctx, hosts[i].host, addrs[hosts[i].host], best))
			}
		}()
	}
	wg.Wait()
	for _, r := range res {
		f.Results = append(f.Results, r...)
	}
	for _, r := range f.Results {
		if r.Outcome != outSkipped {
			f.Connections++
		}
	}
	return f
}

// fakeLine answers the question of the experiment in one line.
func fakeLine(rep *Report) string {
	f := rep.Fake
	if !f.Supported {
		if f.Why == "" {
			return "Поддельный первый пакет (fake) не проверялся."
		}
		return "Поддельный первый пакет (fake) не проверялся: " + f.Why + "."
	}
	var blocked []string
	for _, r := range f.Results {
		if !r.Control && !slices.Contains(blocked, r.Host) {
			blocked = append(blocked, r.Host)
		}
	}
	line := "Поддельный первый пакет (fake) открыл то, чего не открыл ни один из способов 1-28: "
	var yes, unsure []string
	unopened, untried := 0, 0
	for _, h := range blocked {
		if len(collect(rep, h).order) > 0 {
			continue
		}
		unopened++
		// Yes needs the proof: the decoy way opens again and again, and nothing without it does in between.
		var way string
		var opened, fakes, fakeOK, plains, otherOK int
		if !slices.ContainsFunc(f.Results, func(r FakeResult) bool { return r.Host == h && r.Outcome != outSkipped }) {
			untried++
			continue
		}
		for _, r := range f.Results {
			if r.Host != h || r.Outcome == outSkipped {
				continue
			}
			switch {
			case r.Proof:
				way, fakes = r.Strategy, fakes+1
				if r.Outcome == outOK {
					fakeOK++
				}
			case r.Ladder, r.Strategy == "plain":
				if !r.Ladder {
					plains++
				}
				if r.Outcome == outOK {
					otherOK++
				}
			}
			if r.Outcome == outOK && !r.Ladder && r.Strategy != "plain" {
				opened++
			}
		}
		switch {
		case opened == 0:
		case fakeOK >= fakeNeeded && plains >= fakePlains && otherOK == 0:
			e := fmt.Sprintf("%s (%s, открылось %d из %d, без подделки между ними 0 из %d)", h, way, fakeOK, fakes, plains)
			if t := triedOn(rep, h); t < len(probeLadder()) {
				e += fmt.Sprintf(", но из 1-28 здесь проверено только %d", t)
			}
			yes = append(yes, e)
		case otherOK > 0:
			unsure = append(unsure, h+": без подделки он тоже открывался, так что дело не в ней")
		case fakes < fakeRepeats || plains < fakePlains:
			unsure = append(unsure, h+": перепроверить до конца не успели")
		default:
			unsure = append(unsure, fmt.Sprintf("%s: при перепроверке открылось только %d из %d", h, fakeOK, fakes))
		}
	}
	switch {
	case len(blocked) == 0 && rep.Interrupted != nil:
		line += "не проверено, проверка прервана."
	case len(blocked) == 0:
		line += "проверить было не на чем (нет хоста, который не открылся без обхода и принимает соединение)."
	case len(yes) > 0:
		line += "ДА: " + strings.Join(yes, "; ") + "."
	case unopened == 0:
		line += "нет: проверенные хосты открывались и способами из 1-28."
	case untried == unopened:
		line += "не проверено."
	case len(unsure) > 0:
		line += "не доказано: " + strings.Join(unsure, "; ") + "."
	default:
		line += "нет."
	}
	if f.Unusable {
		line += " Но этот результат непригоден, см. первую строку отчёта."
	}
	return line
}

// triedOn counts the strategies that were really tried on the host, plain among them.
func triedOn(rep *Report, host string) int {
	seen := map[string]bool{}
	for _, r := range rep.TLS {
		if r.Host == host && r.Outcome != outSkipped && r.Outcome != outNoAddr {
			seen[r.Strategy] = true
		}
	}
	return len(seen)
}

// fakeTable is the section of the report; there is none on a system without the decoy.
func fakeTable(f FakeReport) []string {
	if !f.Supported {
		return nil
	}
	out := []string{"", "=== Поддельный первый пакет (fake), опыт ===",
		"Перед настоящим ClientHello уходит поддельный (с чужим именем или кусок STUN) с малым TTL: фильтр по пути его видит, сервер не должен.",
		fmt.Sprintf("Соединение идёт через: %s. Соединений для этого раздела: %d.", f.Adapter, f.Connections),
		"reach = поддельный пакет дошёл до сервера (TTL велик). Неудача повторена с паузой 15 мс вместо 5.",
		fmt.Sprintf("%-30s%-24s%-8s%s", "хост", "способ", "пауза", "исход")}
	if f.Unusable {
		out = append(out, "НЕПРИГОДНО: почему, сказано в первой строке отчёта.")
	}
	for _, r := range f.Results {
		host := r.Host
		if r.Control {
			host += " (контроль)"
		}
		o := outcomeCode[r.Outcome]
		if r.NoEvidence {
			o = "не довод: этот TTL доходит до сервера"
		}
		out = append(out, fmt.Sprintf("%-30s%-24s%-8d%s", host, r.Strategy, r.WaitMs, o))
	}
	return out
}
