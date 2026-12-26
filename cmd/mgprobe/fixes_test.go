package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// An answer that begins and breaks off is not an open; a slow one that keeps coming is.
func TestStall(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			for r.Context().Err() == nil {
				w.Write(make([]byte, 100))
				w.(http.Flusher).Flush()
				time.Sleep(100 * time.Millisecond)
			}
			return
		}
		w.Write(make([]byte, 16<<10))
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	t.Cleanup(srv.Close)
	p := testProber(portOf(srv.Listener.Addr()), testRoots(srv))
	r := p.page(context.Background(), testHost, loopback, faces[0], plainStrategy(p))
	if r.Outcome != outStall || r.Bytes != 16<<10 || r.End != "idle-timeout" || short(r) != "открылось и оборвалось" {
		t.Errorf("stall: %+v", r)
	}
	q := fetchReq{Host: testHost, Path: "/", IPs: loopback, Face: faces[0], Strat: plainStrategy(p), Limit: bodyLimit,
		Total: bodyTime, Idle: p.quiet, Partial: true}
	if r := p.fetch(context.Background(), q); r.Outcome != outOK {
		t.Errorf("the speed and hosting checks judge a break themselves: %+v", r)
	}
	q.Path, q.Partial, q.Total, q.Idle = "/slow", false, 1500*time.Millisecond, 2*time.Second
	if r := p.fetch(context.Background(), q); r.Outcome != outOK || r.End != "timeout" {
		t.Errorf("a slow line is not a stall: %+v", r)
	}
}

// Of a page longer than Limit the rest is left where it is: over HTTP/1.1 closing the body can read it (a chunked one here).
func TestLongPageIsNotReadToItsEnd(t *testing.T) {
	const page = 32 << 20
	sent := make(chan int, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := 0
		defer func() { sent <- n }()
		for n < page {
			k, err := w.Write(make([]byte, 32<<10))
			if n += k; err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	p := testProber(portOf(srv.Listener.Addr()), testRoots(srv))
	r := p.page(context.Background(), testHost, loopback, faces[0], plainStrategy(p))
	if r.Outcome != outOK || r.End != "limit" || r.Bytes != bodyLimit || r.ALPN == "h2" {
		t.Fatalf("%+v", r)
	}
	if n := <-sent; n >= page { // what the buffers of the system took is not known, the whole page is too much for them
		t.Errorf("all the %d bytes were read", n)
	}
}

// What the run's own time cut short is "skipped", never a block.
func TestOutOfTime(t *testing.T) {
	silent := rawServer(t, func(c net.Conn) { readHello(c); time.Sleep(2 * time.Second); c.Close() })
	p := testProber(silent, nil)
	p.handshake = 3 * time.Second
	short := func() context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	if r := p.page(short(), testHost, loopback, faces[0], plainStrategy(p)); r.Outcome != outSkipped || r.Detail != outOfTime {
		t.Errorf("in the handshake: %+v", r)
	}
	p.next["tcp/127.0.0.1"] = time.Now().Add(time.Hour)
	if r := p.page(short(), testHost, loopback, faces[0], plainStrategy(p)); r.Outcome != outSkipped {
		t.Errorf("waiting for its turn: %+v", r)
	}
	mt := rawServer(t, func(c net.Conn) { io.Copy(io.Discard, c) })
	m := testProber(mt, nil)
	m.mt = 3 * time.Second
	if r := m.mtOnce(short(), "DC1", net.JoinHostPort("127.0.0.1", strconv.Itoa(mt)), "obfs", 1); r.Outcome != outSkipped {
		t.Errorf("messenger: %+v", r)
	}
	udp := udpServer(t, func([]byte, netip.AddrPort) []byte { return nil })
	if r := testProber(udp, nil).quicOnce(short(), testHost, loopback[0], quicVariant{}); r.Outcome != outSkipped {
		t.Errorf("quic: %+v", r)
	}
}

// resetServer resets every connection after its hello and notes when each arrived.
func resetServer(t *testing.T) (port int, times func() []time.Time) {
	var mu sync.Mutex
	var at []time.Time
	port = rawServer(t, func(c net.Conn) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		buf := make([]byte, 4096)
		for {
			c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, err := c.Read(buf); err != nil {
				break
			}
		}
		c.(*net.TCPConn).SetLinger(0)
		c.Close()
	})
	return port, func() []time.Time {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(at)
	}
}

// Attempts to one address keep their distance even when the answer comes at once, the ordinary connection is
// repeated between the strategies, and the order of the strategies is this run's.
func TestPace(t *testing.T) {
	port, times := resetServer(t)
	p := testProber(port, nil)
	p.handshake, p.gap = 3*time.Second, 200*time.Millisecond
	start := time.Now()
	res := p.hostMatrix(context.Background(), testHost, loopback)
	at := times()
	if len(at) != p.planned(tierLead) || len(at) != 18 {
		t.Fatalf("%d connections, planned %d", len(at), p.planned(tierLead))
	}
	// Counted from the start and not from the attempt before, which may be seen late: a slow machine is only later still.
	// The server ends an attempt after 100 ms, so without the pause the second one would come too early.
	for i, a := range at {
		if d := a.Sub(start); d < time.Duration(i)*p.gap {
			t.Errorf("attempt %d came %v after the start", i, d)
		}
	}
	if d := p.dialled(); d.TCP != 18 || d.Busiest != 18 || d.GapMs != 200 {
		t.Errorf("%+v", d)
	}
	again := 0
	for i, r := range res {
		if r.Again {
			again++
			if r.Strategy != "plain" || r.Face != "chrome" {
				t.Errorf("repeat: %+v", r)
			}
		}
		if i > 0 && r.AtMs < res[i-1].AtMs {
			t.Errorf("times out of order: %d after %d", r.AtMs, res[i-1].AtMs)
		}
	}
	if res[0].Strategy != "plain" || again != 2 {
		t.Errorf("first %s, %d repeats", res[0].Strategy, again)
	}
}

func TestOrder(t *testing.T) {
	p := testProber(1, nil)
	names := func(seed int64, host string) (s []string) {
		p.orderSeed = seed
		for _, a := range p.shuffled(host, p.attempts(tierFull, false)) {
			s = append(s, a.s.Name+"/"+a.f.Name)
		}
		return s
	}
	a := names(1, "a")
	if !slices.Equal(a, names(1, "a")) || slices.Equal(a, names(2, "a")) || slices.Equal(a, names(1, "b")) {
		t.Error("the order does not follow the seed and the host")
	}
	// the faces of one strategy stay together
	seen := map[string]bool{}
	last := ""
	for _, x := range a {
		s, _, _ := strings.Cut(x, "/")
		if s != last && seen[s] {
			t.Fatalf("%s is in two places: %v", s, a)
		}
		seen[s], last = true, s
	}
}

// The mobile profile, and the one of a person who did not say: one face, few strategies, few hosts at a time.
func TestGentle(t *testing.T) {
	port, times := resetServer(t)
	p := testProber(port, nil)
	p.gentle()
	if p.gap != mobileGap || p.together != 3 || p.fakeLimit != 20 || len(p.lead) != 2 {
		t.Fatalf("%v %d %d %d", p.gap, p.together, p.fakeLimit, len(p.lead))
	}
	p.gap, p.handshake = 0, 3*time.Second
	for host, want := range map[string]int{"www.youtube.com": 32, "i.ytimg.com": 4, "ya.ru": 4} {
		before := len(times())
		for _, r := range p.hostMatrix(context.Background(), host, loopback) {
			if r.Face != "chrome" {
				t.Errorf("%s: face %s", host, r.Face)
			}
		}
		if got := len(times()) - before; got != want || p.planned(p.tiers[host]) < want {
			t.Errorf("%s: %d connections, want %d", host, got, want)
		}
	}
}

// A site that did not answer three times in a row ends the run; a site that never answered ends nothing.
func TestWatchLine(t *testing.T) {
	srv, roots := tlsServer(t, false)
	p := testProber(portOf(srv.Listener.Addr()), roots)
	p.watched, p.watchEvery, p.recheck = []string{testHost}, 100*time.Millisecond, 100*time.Millisecond
	addrs := map[string][]netip.Addr{testHost: loopback}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.watchLine(ctx, cancel, addrs)
	}()
	time.Sleep(500 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("stopped while the site answers")
	}
	srv.Listener.Close()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the lost line was not noticed")
	}
	if ctx.Err() == nil || p.cut == nil || p.cut.Slept {
		t.Fatalf("%v %+v", ctx.Err(), p.cut)
	}

	q := testProber(portOf(srv.Listener.Addr()), roots) // nobody listens there now
	q.watched, q.watchEvery, q.recheck = []string{testHost}, 50*time.Millisecond, 50*time.Millisecond
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	q.watchLine(ctx2, cancel2, addrs)
	if q.cut != nil {
		t.Errorf("a site that never answered: %+v", q.cut)
	}
}

// After a failed look the next ones come at once, not after another whole interval, and two failures end nothing.
func TestWatchLineSecondLook(t *testing.T) {
	srv, roots := tlsServer(t, false)
	// in front of the server, so that "gone" is a failure at once on every system (a closed port takes Windows 2 s)
	var gone atomic.Bool
	port := rawServer(t, func(c net.Conn) {
		defer c.Close()
		if gone.Load() {
			return
		}
		s, err := net.Dial("tcp4", srv.Listener.Addr().String())
		if err != nil {
			return
		}
		defer s.Close()
		go io.Copy(s, c)
		io.Copy(c, s)
	})
	p := testProber(port, roots)
	if p.recheck != 3*time.Second {
		t.Fatalf("the next look comes after %v", p.recheck)
	}
	p.watched, p.watchEvery, p.recheck = []string{testHost}, 3*time.Second, 50*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	time.AfterFunc(time.Second, func() { gone.Store(true) }) // after the first look, before the next
	p.watchLine(ctx, cancel, map[string][]netip.Addr{testHost: loopback})
	if d := time.Since(start); p.cut == nil || d > 4500*time.Millisecond { // without the early look: 6 s
		t.Errorf("stopped after %v, %+v", d, p.cut)
	}
}

func TestWatchClock(t *testing.T) {
	p := testProber(1, nil)
	p.tick = 10 * time.Millisecond
	base := time.Now().Round(0)
	p.t0 = base
	n := 0
	p.clock = func() time.Time { // three ordinary seconds, then the computer wakes up an hour later
		n++
		if n > 4 {
			return base.Add(time.Hour)
		}
		return base.Add(time.Duration(n) * time.Second)
	}
	stopped := false
	p.watchClock(make(chan struct{}), func() { stopped = true })
	if !stopped || p.cut == nil || !p.cut.Slept || p.cut.Second != 4 {
		t.Fatalf("%v %+v", stopped, p.cut)
	}
	q := testProber(1, nil)
	done := make(chan struct{})
	close(done)
	q.watchClock(done, func() { t.Error("stopped a run with no jump") })
}

func TestConclude(t *testing.T) {
	row := func(host, outcome string, at int64) TLSResult {
		return TLSResult{Host: host, Face: "chrome", Strategy: "plain", Outcome: outcome, AtMs: at}
	}
	rep := &Report{TLS: []TLSResult{row("ya.ru", outOK, 100), row("discord.com", outReset, 200), row("t.me", outReset, 9000)},
		Big: []BigResult{{Outcome: outOK, AtMs: 9000, End: "idle-timeout", Freeze: true}, {Outcome: outOK, AtMs: 9000, End: "limit"},
			{Outcome: outOK, AtMs: 200, End: "idle-timeout", Freeze: true}},
		Voice: VoiceUDP{Hold: &HoldResult{}}}
	conclude(rep, &Interruption{Second: 5, fromMs: 5000})
	if rep.TLS[1].Outcome != outReset || rep.TLS[2].Outcome != outSkipped || rep.Big[0].Freeze || rep.Voice.Hold != nil {
		t.Errorf("%+v", rep.TLS)
	}
	if len(rep.Unusable) != 1 || !strings.Contains(rep.Unusable[0], "перестала отвечать на 5-й секунде") {
		t.Errorf("%v", rep.Unusable)
	}
	if b := rep.Big; b[0].Outcome != outSkipped || b[1].Outcome != outOK || b[2].Outcome != outOK || !b[2].Freeze {
		t.Errorf("%+v", b)
	}
	if f := findingOfRun(rep); f == nil || f.Lost != 5 || f.Slept {
		t.Errorf("%+v", f)
	}

	rep = &Report{TLS: []TLSResult{row("ya.ru", outSilence, 1), row("www.wikipedia.org", outReset, 1), row("discord.com", outOK, 1)}}
	conclude(rep, nil)
	if !rep.NoControl || len(rep.Unusable) != 1 || !rep.Fake.Unusable {
		t.Errorf("no control site: %v", rep.Unusable)
	}
	if f := findingOfRun(rep); f == nil || !f.NoControl {
		t.Errorf("%+v", f)
	}
	if !strings.Contains(render(rep), "РЕЗУЛЬТАТ НЕПРИГОДЕН: не открылся ни один из обычных сайтов") {
		t.Error("the first line does not say it")
	}

	rep = &Report{TLS: []TLSResult{row("ya.ru", outOK, 1), {Host: "discord.com", Inspector: "ESET"}}}
	conclude(rep, nil)
	if len(rep.Unusable) != 0 || findingOfRun(rep) != nil || strings.Join(rep.Environment.Inspector, ",") != "ESET" {
		t.Errorf("%v %v", rep.Unusable, rep.Environment.Inspector)
	}
}

// A VPN program that only runs does not spoil a run; its tunnel does.
func TestEnvironmentJudge(t *testing.T) {
	clean := Environment{VPN: []string{"tailscaled", "warp-svc"}, Routes: []IfType{newIfType(23)}, DNSStub: []string{"discord.com: private"},
		WinDivert: "not-loaded"}
	clean.judge()
	if clean.Distorted || len(clean.Notes) != 3 || findingOf(clean) != nil {
		t.Errorf("%+v", clean)
	}
	if l := strings.Join(clean.lines(), "\n"); strings.Contains(l, "искажены") || !strings.Contains(l, "warp-svc") {
		t.Error(l)
	}
	unknown := Environment{VPN: []string{"tor"}} // the routes could not be read
	unknown.judge()
	if !unknown.Distorted {
		t.Error("a VPN program with unknown routes was waved through")
	}
	for _, ty := range []int{1, 99} { // an interface of a kind the probe does not know may be the VPN's own
		odd := Environment{VPN: []string{"warp-svc"}, Routes: []IfType{newIfType(ty)}}
		odd.judge()
		if !odd.Distorted || strings.Contains(strings.Join(odd.Notes, "\n"), "warp-svc") {
			t.Errorf("a VPN program with a route of type %d: %+v", ty, odd)
		}
	}
	on := clean
	on.addRoutes([]int{23, 53})
	on.judge()
	if f := findingOf(on); !on.Distorted || f == nil || !f.Tunnel || strings.Join(f.Tools, ",") != "tailscaled,warp-svc" {
		t.Errorf("%+v", on)
	}
	for _, e := range []Environment{{Tools: []string{"winws"}}, {Tools: []string{"adguardsvc"}}, {Tools: []string{"proxifier"}}} {
		if len(unusable(e)) == 0 {
			t.Errorf("%v runs and the run holds", e.Tools)
		}
	}
	if got := matchTools([]string{"Adguard.exe", "AdguardSvc.exe", "openvpn.exe"}, bypassTools); strings.Join(got, ",") != "adguard,adguardsvc,openvpn" {
		t.Errorf("%v", got)
	}
	if got := matchTools([]string{"mistgate-client", "clash-verge-ser", "clash-verge"}, vpnTools); strings.Join(got, ",") != "clash-verge,clash-verge-service,mistgate-clientd" {
		t.Errorf("names cut by Linux: %v", got)
	}
}

// Fourteen names asked of a dead resolver take as long as one.
func TestEnvironmentAsksAtOnce(t *testing.T) {
	p := testProber(1, nil)
	p.system = func(ctx context.Context, name string) ([]netip.Addr, error) {
		time.Sleep(time.Second)
		return []netip.Addr{netip.MustParseAddr("198.18.0.1")}, nil
	}
	start := time.Now()
	e := p.checkEnvironment(context.Background())
	if d := time.Since(start); d > 9*time.Second || len(e.DNSStub) < 14 {
		t.Errorf("%v, %d stubs", d, len(e.DNSStub))
	}
}

// A provider that answers with a public address of its own is overruled by DNS over HTTPS.
func TestDNSDiffer(t *testing.T) {
	doh := dohServer(t)
	p := testProber(443, nil)
	p.dohClient, p.alive = doh.Client(), []dohEndpoint{{"live", doh.URL + "/dns-query", false}}
	p.system = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.1")}, nil
	}
	r := p.resolve(context.Background(), "localhost")
	if r.Verdict != "differ" || r.Used != "doh" || len(r.addrs) != 1 || r.addrs[0].String() != "93.184.216.34" {
		t.Errorf("%+v", r)
	}
	if !newProber(nil).dohClient.Transport.(*http.Transport).ForceAttemptHTTP2 {
		t.Error("DoH without HTTP/2: Quad9 refuses")
	}
}

// Error texts carry no address, no interface name and nothing out of a certificate that is not ours.
func TestNothingLeaksThroughErrors(t *testing.T) {
	for _, s := range []string{
		"lookup ya.ru on [fe80::1%enx001122334455]:53: read udp [fe80::2%wlp3s0]:4000->[fe80::1%wlp3s0]:53: i/o timeout",
		"dial tcp [::ffff:192.168.1.1]:443: refused", "read udp 192.168.1.5:5000->192.168.1.1:53: timeout",
	} {
		for _, bad := range []string{"enx", "001122", "wlp3s0", "192.168", ".1.1"} {
			if got := scrub(s); strings.Contains(got, bad) {
				t.Errorf("%q in %q", bad, got)
			}
		}
	}
	srv, roots := tlsServer(t, false)
	p := testProber(portOf(srv.Listener.Addr()), roots)
	r := p.page(context.Background(), "www.youtube.com", loopback, faces[0], plainStrategy(p))
	if r.Outcome != outCert || strings.Contains(r.Detail, "example.com") || r.Detail == "" {
		t.Errorf("someone else's certificate: %+v", r)
	}
	for issuer, want := range map[string]string{
		"CN=Kaspersky Anti-Virus Personal Root,O=AO Kaspersky Lab": "Kaspersky", "CN=ESET SSL Filter CA": "ESET",
		"CN=Avast Web/Mail Shield Root": "Avast", "O=Dr.Web,CN=x": "Dr.Web", "CN=AdGuard Personal CA": "AdGuard",
		"CN=R11,O=Let's Encrypt,C=US": "", "CN=Home Router Reset CA of Ivanov": "",
	} {
		if got := inspectorOf(issuer); got != want {
			t.Errorf("%s: %q, want %q", issuer, got, want)
		}
	}
}

func TestReportPlaceAndName(t *testing.T) {
	exeDir, home := t.TempDir(), t.TempDir()
	exe := filepath.Join(exeDir, "mgprobe")
	if d := reportDir("windows", exe, home); d != exeDir {
		t.Errorf("beside the program: %s", d)
	}
	if d := reportDir("darwin", exe, home); d != home {
		t.Errorf("on macOS: %s", d)
	}
	if d := reportDir("linux", filepath.Join(exeDir, "gone", "mgprobe"), home); d != os.TempDir() {
		t.Errorf("a folder that cannot be written: %s", d)
	}
	if reportName != "Отчёт проверки сети.txt" || filepath.Base(reportPath()) != reportName {
		t.Errorf("%s", reportPath())
	}
	want := filepath.Join(exeDir, reportName)
	if got, err := writeReport(want, "x"); err != nil || got != want {
		t.Errorf("%s %v", got, err)
	}
	// a system that refuses the name: a directory in its place does the refusing here
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, reportName), 0o755)
	got, err := writeReport(filepath.Join(dir, reportName), "x")
	if err != nil || got != filepath.Join(dir, fallbackName) {
		t.Errorf("%s %v", got, err)
	}
}

func TestFilterQuestion(t *testing.T) {
	for in, want := range map[string]string{"да": "yes", "yes": "yes", "Нет": "no", "no": "no", "не знаю": "unknown", "unknown": "unknown", "": ""} {
		if got := (Input{Filter: in}).clean().Filter; got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	rep := syntheticReport()
	rep.Input.Filter = "yes"
	if text := render(rep); !strings.Contains(text, "антивирус с проверкой сайтов: да") || !strings.Contains(text, "программа не видит") {
		t.Error("the answer is not in the report")
	}
}

// The repeats of the ordinary connection are told apart from the first ones, and a change is said.
func TestChangedPlain(t *testing.T) {
	row := func(strategy, outcome string, again bool) TLSResult {
		return TLSResult{Host: "discord.com", Face: "chrome", Strategy: strategy, Outcome: outcome, Again: again}
	}
	rep := &Report{TLS: []TLSResult{row("plain", outOK, false), row("split1", outReset, false), row("plain", outReset, true)}}
	if v := collect(rep, "discord.com").describe(); !strings.Contains(v, "открывается без обхода") || !strings.Contains(v, "1 из 1 повторов") {
		t.Error(v)
	}
	rep = &Report{TLS: []TLSResult{row("plain", outReset, false), row("plain", outOK, true)}}
	if v := collect(rep, "discord.com").describe(); strings.Contains(v, "открывается без обхода") || !strings.Contains(v, "ВНИМАНИЕ") {
		t.Error(v)
	}
}

// One silent server may be down; "closed" is for all of them silent while UDP gets out.
func TestVoiceClosedWording(t *testing.T) {
	closed := func(ips ...string) *Report {
		rep := &Report{Voice: VoiceUDP{List: "discord", STUN: []STUNResult{{Outcome: outOK}}}}
		for _, ip := range ips {
			rep.Voice.Targets = append(rep.Voice.Targets, VoiceTarget{Addr: ip, Verdict: "closed"})
		}
		return rep
	}
	if l := strings.Join(voiceSummary(closed("a")), "\n"); strings.Contains(l, "VPN") || !strings.Contains(l, "молчат") {
		t.Error(l)
	}
	if l := strings.Join(voiceSummary(closed("a", "b", "c", "d")), "\n"); !strings.Contains(l, "закрыты: без VPN") {
		t.Error(l)
	}
	old := closed("a", "b", "c", "d")
	old.Voice.List = "built-in"
	if l := strings.Join(voiceSummary(old), "\n"); strings.Contains(l, "VPN") || !strings.Contains(l, "могли устареть") {
		t.Error(l)
	}
}

// A run cut before an attempt was made says "not checked" about it, never that it is blocked.
func TestNothingTried(t *testing.T) {
	rep := &Report{Profile: "mobile", Interrupted: &Interruption{Second: 45}}
	for _, s := range services {
		for _, h := range s.Hosts {
			o := outSkipped
			if h == "discord.com" {
				o = outReset // one host was tried before the line went
			}
			rep.TLS = append(rep.TLS, TLSResult{Host: h, Face: "chrome", Strategy: "plain", Outcome: o},
				TLSResult{Host: h, Face: "chrome", Strategy: "split1", Outcome: outSkipped},
				TLSResult{Host: h, Face: "chrome", Strategy: "plain", Outcome: outSkipped, Again: true})
		}
	}
	rep.VoiceTLS = []VoiceTLSResult{{443, TLSResult{Strategy: "plain", Outcome: outSkipped}}}
	rep.Voice = VoiceUDP{STUN: []STUNResult{{Outcome: outSkipped}}, Targets: []VoiceTarget{{Addr: "a", Verdict: "skipped"}}}
	rep.Big = []BigResult{{Provider: "Hetzner", TLS: "1.3", Outcome: outSkipped}}
	rep.QUIC = []QUICResult{{Host: "www.youtube.com", Variant: "bare", Outcome: outSkipped}}
	rep.MTProto = []MTResult{{DC: "DC1", Variant: "obfs", Outcome: outSkipped}}
	rep.Fake = FakeReport{Supported: true, Results: []FakeResult{{TLSResult: TLSResult{Host: "t.me", Strategy: "fake:stun,2", Outcome: outSkipped}}}}
	text := strings.Join(summarize(rep), "\n")
	for _, want := range []string{
		"Контроль: не проверено.", "ya.ru: не проверено", "t.me: не проверено",
		"Discord: без обхода открывается 0 из 1 хостов, не открывается 1; не проверено 3.",
		"(latency.discord.media): не проверено.", "Контроль UDP (STUN Google и Cloudflare): не проверено.",
		"Discord, голос по UDP: не проверено.", "не проводилось, проверка прервана.",
		"Зарубежные датацентры: не проверено.", "QUIC www.youtube.com: не проверено.",
		"вариант obfs: не проверено.", "1-28: не проверено.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the summary lacks %q", want)
		}
	}
	for _, bad := range []string{"дальше режут ()", "не открываются:", "ответили 0 из", "ни с ними", "ни один адрес не ответил", "UDP наружу",
		"ни один способ не открыл", "не ломали"} {
		if strings.Contains(text, bad) {
			t.Errorf("the summary says %q about what was not tried", bad)
		}
	}
	if t.Failed() {
		t.Log(text)
	}

	// and on a mobile line the first line asks not to run it again
	rep.Unusable = []string{"сеть перестала отвечать на 45-й секунде проверки"}
	if l := render(rep); !strings.Contains(l, "Не повторяйте её сегодня") || strings.Contains(l, "запустите проверку ещё раз") {
		t.Error("the advice after a lost mobile line")
	}
	if f := findingOfRun(rep); f == nil || !f.Mobile || f.Lost != 45 {
		t.Errorf("%+v", f)
	}
	rep.Profile = "home"
	if lostAdvice(rep) != "" {
		t.Error("a home line may be tried again")
	}
}

// A report beside a program that runs from inside an archive is not "beside" anything a person can find.
func TestPlaceOf(t *testing.T) {
	temp := filepath.Join(t.TempDir(), "Temp")
	for dir, want := range map[string]string{
		temp: "temp", filepath.Join(temp, "Temp1_kit.zip", "Проверка сети Mistgate"): "temp",
		temp + "orary": "beside", filepath.Dir(temp): "beside",
	} {
		if got := placeOf(filepath.Join(dir, reportName), temp); got != want {
			t.Errorf("%s: %s, want %s", dir, got, want)
		}
	}
}

// Some providers answer with one address of their own for every blocked name.
func TestOneAddressForManyDomainsIsABlockPage(t *testing.T) {
	d := func(name, verdict string, system ...string) DNSResult {
		return DNSResult{Name: name, Verdict: verdict, System: system}
	}
	dns := []DNSResult{
		d("discord.com", "differ", "203.0.113.7"), d("gateway.discord.gg", "differ", "203.0.113.7"),
		d("www.wikipedia.org", "differ", "198.51.100.5"), d("en.wikipedia.org", "differ", "198.51.100.5"), // one owner, another region
		d("www.microsoft.com", "differ", "198.51.100.9"),
		d("a.example", "same", "192.0.2.1"), d("b.test", "same", "192.0.2.1"), // shared hosting, confirmed by DoH
	}
	// DNS over HTTPS was closed, so only a resolver over plain UDP knew the real address.
	dns[0].DoH, dns[0].DoHFrom, dns[0].Used, dns[0].addrs = []string{"192.0.2.10"}, "udp 192.0.2.53", "system", parseAddrs(dns[0].System)
	markBlockPage(dns)
	if a := dns[0].addrs; dns[0].Used != "doh" || len(a) != 1 || a[0].String() != "192.0.2.10" {
		t.Errorf("the probe goes to %v from %s, not to the real address", a, dns[0].Used)
	}
	want := []string{"system-blockpage", "system-blockpage", "differ", "differ", "differ", "same", "same"}
	for i, w := range want {
		if dns[i].Verdict != w {
			t.Errorf("%s: %s, want %s", dns[i].Name, dns[i].Verdict, w)
		}
	}
	rep := syntheticReport()
	rep.DNS = dns
	if text := render(rep); !strings.Contains(text, "вернул заглушку у 2, расходится с DoH у 3") || strings.Contains(text, "после N КБ") {
		t.Error("the summary does not count the block page")
	}
}

// An open line: the summary is written for no broken download too.
func TestBigLinesWithoutABreak(t *testing.T) {
	for _, r := range []BigResult{
		{Provider: "A", TLS: "1.3", Outcome: outOK, Bytes: 256 << 10, End: "limit"},
		{Provider: "A", TLS: "1.3", Outcome: outConnTimeout},
	} {
		lines := bigLines([]BigResult{r})
		if last := lines[len(lines)-1]; strings.Contains(last, "обрыв после") || r.Outcome != outOK && !strings.Contains(last, "не удалось проверить") {
			t.Errorf("%q", last)
		}
	}
	reset := BigResult{Provider: "B", TLS: "1.3", Outcome: outOK, Bytes: 100 << 10, End: "reset"}
	frozen := BigResult{Provider: "C", TLS: "1.3", Outcome: outOK, Bytes: 16 << 10, End: "idle-timeout", Freeze: true}
	for _, c := range []struct {
		big        []BigResult
		want, lack string
	}{
		{[]BigResult{reset}, "оборвалось в другом месте у 1 из 1 (B)", "не обрывается"},
		{[]BigResult{frozen, reset}, "обрыв после ~16 КБ у 1 из 2 (C); оборвалось в другом месте у 1 из 2 (B)", "не обрывается"},
	} {
		lines := bigLines(c.big)
		if last := lines[len(lines)-1]; !strings.Contains(last, c.want) || strings.Contains(last, c.lack) {
			t.Errorf("%q", last)
		}
	}
}
