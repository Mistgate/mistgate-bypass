package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/mistgate/mistgate-bypass/dpi"
	"golang.org/x/net/http2"
)

// prober holds what differs between a real run and a test against loopback.
type prober struct {
	port      int
	roots     *x509.CertPool // nil: the system's
	doh       []dohEndpoint
	alive     []dohEndpoint // the endpoints that answered the reachability probe
	dohClient *http.Client
	ladder    []dpi.Strategy
	lead      []dpi.Strategy  // the leading strategies, see strategies.go
	tiers     map[string]tier // how much of the ladder a host gets
	voice     voiceConfig
	canFake   bool // the system can send a decoy, see fake.go
	dial      time.Duration
	handshake time.Duration
	response  time.Duration
	mt        time.Duration // wait for the messenger answer
	freeze    time.Duration // silence that ends a download
	quiet     time.Duration // silence that breaks off the answer of a page

	stallIdle     time.Duration // 0: the constant; the same for the experiment of stall.go
	stallHosts    int           // providers it asks
	stallTogether int           // connections to one of them at a time

	// The pace of the run, see pace.go.
	gap          time.Duration // between two attempts to one address
	together     int           // hosts of the matrix at a time
	faces        []face        // the faces of the matrix
	orderSeed    int64         // of this run's order of the strategies
	watched      []string      // hosts of which one opens while there is a line
	watchEvery   time.Duration // between two looks at them
	recheck      time.Duration // before the next look, after a failed one
	tick         time.Duration // between two looks at the clock
	clock        func() time.Time
	system       func(ctx context.Context, name string) ([]netip.Addr, error) // the system resolver
	t0           time.Time                                                    // the start of the run
	fakeLimit    int                                                          // connections of the decoy experiment
	fakeControls int                                                          // of them for the control host
	fakeBlocked  int                                                          // blocked hosts it is tried on

	mu          sync.Mutex
	next        map[string]time.Time // when an address may be tried again
	dials       map[string]int
	cut         *Interruption
	progress    func(Progress) // called one at a time; may be nil
	done, total int
	left        map[string]int // units each stage still has to report
}

// Progress is one step of a run: which part of it moved, how far the whole run is, and a line for a person.
type Progress struct {
	Stage       string // env, dns, tls, big, stall, quic, mtproto, voice-tls, voice-udp, voice-hold, speed or fake
	Done, Total int
	Text        string // empty when only the count moved
}

// Input is what the person who runs the probe says about the connection; every field may be empty.
type Input struct {
	Provider string `json:"provider"`
	City     string `json:"city"`
	Link     string `json:"link"`   // home, mobile or empty
	Filter   string `json:"filter"` // a bypass or filter the program cannot see: yes, no, unknown or empty
}

func newProber(progress func(Progress)) *prober {
	ladder := probeLadder()
	return &prober{
		port: 443, doh: dohEndpoints, progress: progress, ladder: ladder, lead: leading(ladder), tiers: hostTiers,
		voice: defaultVoice(), canFake: dpi.CanFake, left: map[string]int{},
		dial: dialTimeout, handshake: handshakeTime, response: responseTime, mt: mtprotoTime, freeze: freezeIdle, quiet: idleTime,
		stallHosts: 3, stallTogether: 4,
		gap: homeGap, together: 64, faces: faces, watched: services[0].Hosts, watchEvery: watchEvery, recheck: recheck, tick: time.Second,
		clock: func() time.Time { return time.Now().Round(0) }, // Round drops the monotonic reading: the wall clock is wanted
		system: func(ctx context.Context, name string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
		},
		t0: time.Now(), next: map[string]time.Time{}, dials: map[string]int{},
		fakeLimit: fakeLimit, fakeControls: fakeControls, fakeBlocked: fakeBlocked,
		dohClient: &http.Client{
			Transport: &http.Transport{ // no proxy: the probe must show the network, not a configured detour
				Proxy:               nil,
				DialContext:         (&net.Dialer{Timeout: dohTime}).DialContext,
				ForceAttemptHTTP2:   true, // a dialer of our own switches HTTP/2 off, and Quad9 refuses without it
				TLSHandshakeTimeout: dohTime,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// expect adds a stage of n units to the run.
func (p *prober) expect(stage string, n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.left[stage] += n
	p.total += n
}

// emit counts up to n units of the stage as done and reports the line, if there is one.
func (p *prober) emit(stage string, n int, text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n = max(0, min(n, p.left[stage]))
	p.left[stage] -= n
	p.done += n
	if p.progress != nil && (text != "" || n > 0) {
		p.progress(Progress{Stage: stage, Done: p.done, Total: p.total, Text: text})
	}
}

// logf reports one finished unit of the stage.
func (p *prober) logf(stage, format string, a ...any) { p.emit(stage, 1, fmt.Sprintf(format, a...)) }

// finish counts whatever a stage did not need.
func (p *prober) finish(stage string) { p.emit(stage, int(^uint(0)>>1), "") }

// TLSResult is one connection to one host with one face and one strategy.
type TLSResult struct {
	Host     string   `json:"host"`
	Face     string   `json:"face,omitempty"`
	Strategy string   `json:"strategy"`
	Outcome  string   `json:"outcome"`
	Detail   string   `json:"detail,omitempty"`
	Attempts []string `json:"attempts,omitempty"` // outcomes of every attempt, when there was more than one
	Addr     string   `json:"addr,omitempty"`
	TLS      string   `json:"tls,omitempty"`  // negotiated version
	ALPN     string   `json:"alpn,omitempty"` // h2 or http/1.1
	Status   int      `json:"http_status,omitempty"`
	TTFBMs   int64    `json:"ttfb_ms,omitempty"` // request written to response headers
	Bytes    int64    `json:"bytes,omitempty"`   // body bytes read
	ReadMs   int64    `json:"read_ms,omitempty"` // headers to the end of reading
	Kbps     int64    `json:"kbit_per_s,omitempty"`
	End      string   `json:"end,omitempty"` // why reading stopped: eof, limit, timeout or an outcome

	AtMs      int64  `json:"at_ms"`                // start of the connection, from the start of the run
	ConnectMs int64  `json:"connect_ms,omitempty"` // the TCP connect
	Again     bool   `json:"again,omitempty"`      // the ordinary connection repeated between strategies
	Wire      int64  `json:"-"`                    // bytes the socket has brought, the handshake among them
	Hidden    bool   `json:"-"`                    // the answer began and stopped before its headers could be read (Partial only)
	Inspector string `json:"inspector,omitempty"`  // the certificate came from this antivirus or filter
}

// fetchReq describes one attempt.
type fetchReq struct {
	Host, Path string
	IPs        []netip.Addr
	Face       face
	Strat      dpi.Strategy
	Port       int           // 0: the prober's
	Wait       time.Duration // for a fake: how long the decoy is given to leave
	Body       io.Writer     // where the body goes, if the caller wants it
	Limit      int64         // body bytes to read at most
	Total      time.Duration // body reading time at most
	Idle       time.Duration // no data for this long ends the reading; at least Total means no separate limit
	Partial    bool          // an answer that breaks off still counts: the speed and hosting checks judge it themselves
	Agent      string        // User-Agent; empty: the browser's
	Range      bool          // ask for Limit bytes of the file and no more
}

// fetch does one full attempt: connect, handshake with the strategy and face, GET, read the body.
func (p *prober) fetch(ctx context.Context, q fetchReq) (r TLSResult) {
	r = TLSResult{Host: q.Host, Face: q.Face.Name, Strategy: q.Strat.Name}
	defer func() {
		// what the run's time cut short is not the network's doing
		if (r.Outcome != outOK || r.End != "eof" && r.End != "limit") && over(ctx) {
			r.Outcome, r.Detail = outSkipped, outOfTime
		}
	}()
	port, urlHost := p.port, q.Host
	if q.Port != 0 {
		port = q.Port
		if port != 443 {
			urlHost = net.JoinHostPort(q.Host, strconv.Itoa(port))
		}
	}
	conn, ip, start, err := p.connect(ctx, q.IPs, port)
	r.AtMs = start.Sub(p.t0).Milliseconds()
	if err != nil {
		r.Outcome, r.Detail = classify(err)
		if r.Outcome == outSilence {
			r.Outcome = outConnTimeout
		}
		return r
	}
	defer conn.Close()
	r.Addr, r.ConnectMs = ip.String(), time.Since(start).Milliseconds()

	_ = conn.SetDeadline(time.Now().Add(p.handshake))
	first := dpi.FirstWrite(conn, q.Strat)
	if q.Wait > 0 {
		first = &waitFirst{Conn: conn, tcp: conn, s: q.Strat, wait: q.Wait}
	}
	raw := &heardConn{Conn: first}
	defer func() { r.Wire = raw.bytes() }()
	uc, err := q.Face.handshake(ctx, raw, q.Host, p.roots)
	if err != nil {
		r.Outcome, r.Detail = classify(err)
		var ua x509.UnknownAuthorityError
		if errors.As(err, &ua) && ua.Cert != nil {
			r.Inspector = inspectorOf(ua.Cert.Issuer.String())
		}
		return r
	}
	st := uc.ConnectionState()
	r.TLS, r.ALPN = tlsName(st.Version), st.NegotiatedProtocol
	if len(st.PeerCertificates) > 0 {
		r.Inspector = inspectorOf(st.PeerCertificates[0].Issuer.String())
	}

	_ = conn.SetDeadline(time.Now().Add(p.response))
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+urlHost+q.Path, nil)
	req.Header.Set("User-Agent", cmp.Or(q.Agent, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"))
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "identity")
	if q.Range {
		req.Header.Set("Range", "bytes=0-"+strconv.FormatInt(q.Limit-1, 10))
	}
	sent, shaken := time.Now(), raw.bytes()
	last := sent.Add(p.response + q.Total) // the end of it all
	if q.Partial {
		raw.wait(sent, p.response, last) // a slow line can take longer than that to bring the TLS record with the headers
	}
	var resp *http.Response
	if st.NegotiatedProtocol == "h2" {
		var cc *http2.ClientConn
		// Frames of 16 KB, as a browser takes them: of a longer one nothing can be read before its last byte.
		if cc, err = (&http2.Transport{DisableCompression: true, MaxReadFrameSize: 16 << 10}).NewClientConn(uc); err == nil {
			resp, err = cc.RoundTrip(req)
		}
	} else {
		req.Close = true
		if err = req.Write(uc); err == nil {
			resp, err = http.ReadResponse(bufio.NewReader(uc), req)
		}
		if err == nil { // Close of a chunked body reads it to its end, however long; the connection is closed anyway
			resp.Body = io.NopCloser(resp.Body)
		}
	}
	if err != nil {
		r.Outcome, r.Detail = classify(err)
		if r.Outcome == outOther && raw.timedOut() { // http2 hides the deadline error inside its own
			r.Outcome = outSilence
		}
		r.Detail = "after handshake: " + r.Detail
		r.Hidden = q.Partial && r.Outcome == outSilence && raw.bytes()-shaken >= answerFrom && time.Since(raw.last()) >= p.response*9/10
		return r
	}
	defer resp.Body.Close()
	got := time.Now()
	r.Outcome, r.Status, r.TTFBMs = outOK, resp.StatusCode, got.Sub(sent).Milliseconds()

	// Read with a deadline that moves: Idle after whatever the socket brings, but never past Total from the headers.
	end := got.Add(q.Total)
	if end.After(last) {
		end = last
	}
	raw.wait(got, q.Idle, end)
	buf := make([]byte, 32<<10)
	var n int64
	for n < q.Limit {
		k, err := resp.Body.Read(buf[:min(int64(len(buf)), q.Limit-n)])
		n += int64(k)
		if q.Body != nil {
			q.Body.Write(buf[:k])
		}
		if err == io.EOF {
			r.End = "eof"
			break
		}
		if err != nil {
			r.End, _ = classify(err)
			// http2 hides the deadline error inside its own, so the clock is asked too
			if r.End == outSilence || !time.Now().Before(raw.until().Add(-time.Millisecond)) {
				r.End = "idle-timeout"
				if time.Since(raw.last()) < q.Idle/2 {
					r.End = "timeout" // data was still coming when the time for the body ran out
				}
			}
			break
		}
	}
	if n >= q.Limit {
		r.End = "limit"
	}
	// A filter may let the headers and some 16 KB through and then stop: that is not an open.
	if !q.Partial && r.End != "eof" && r.End != "limit" && r.End != "timeout" {
		r.Outcome = outStall
	}
	done := time.Now()
	r.Bytes, r.ReadMs = n, done.Sub(got).Milliseconds()
	if ms := done.Sub(sent).Milliseconds(); ms > 0 {
		r.Kbps = n * 8 / ms
	}
	return r
}

// heardConn remembers when the other side last sent anything. The body cannot say it: a chunked one hands its data over
// together with the error that ended the wait for more, and a TLS record is not in it before its last byte.
type heardConn struct {
	net.Conn
	mu   sync.Mutex
	n    int64
	at   time.Time
	err  error         // what ended the reading
	idle time.Duration // once wait has been called: the silence that ends the reading
	end  time.Time     // and its end in any case
	dead time.Time     // the deadline in force
}

// wait starts a part of the reading: from now on every byte that comes moves the deadline.
func (c *heardConn) wait(now time.Time, idle time.Duration, end time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.idle, c.end = idle, end
	c.move(now)
}

func (c *heardConn) move(now time.Time) {
	if c.dead = now.Add(c.idle); c.dead.After(c.end) {
		c.dead = c.end
	}
	_ = c.SetDeadline(c.dead)
}

func (c *heardConn) until() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dead
}

func (c *heardConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.mu.Lock()
		c.n += int64(n)
		c.at = time.Now()
		if !c.end.IsZero() {
			c.move(c.at)
		}
		c.mu.Unlock()
	}
	if err != nil {
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
	}
	return n, err
}

// timedOut says the reading ended by the deadline, and not because the other side or the path broke the connection.
func (c *heardConn) timedOut() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return errors.Is(c.err, os.ErrDeadlineExceeded)
}

func (c *heardConn) bytes() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func (c *heardConn) last() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func tlsName(v uint16) string {
	switch v {
	case 0x0304:
		return "1.3"
	case 0x0303:
		return "1.2"
	}
	return fmt.Sprintf("0x%04x", v)
}

// connect dials the first two addresses in turn, each at its turn, and says when the dial that counts started.
func (p *prober) connect(ctx context.Context, ips []netip.Addr, port int) (*net.TCPConn, netip.Addr, time.Time, error) {
	last := error(net.UnknownNetworkError("no address"))
	start := time.Now()
	for _, ip := range ips[:min(2, len(ips))] {
		if !p.turn(ctx, "tcp/"+ip.String()) {
			return nil, netip.Addr{}, time.Now(), context.DeadlineExceeded
		}
		start = time.Now()
		c, err := (&net.Dialer{Timeout: p.dial}).DialContext(ctx, "tcp4", netip.AddrPortFrom(ip, uint16(port)).String())
		if err == nil {
			return c.(*net.TCPConn), ip, start, nil
		}
		last = err
	}
	return nil, netip.Addr{}, start, last
}

// page fetches the front page of host for the matrix: a little of the body is enough.
func (p *prober) page(ctx context.Context, host string, ips []netip.Addr, f face, s dpi.Strategy) TLSResult {
	return p.fetch(ctx, fetchReq{Host: host, Path: "/", IPs: ips, Face: f, Strat: s, Limit: bodyLimit, Total: bodyTime, Idle: p.quiet})
}

// hostMatrix runs the strategies against one host, as many as its tier asks for (see strategies.go). The plain
// strategy goes first, on the browser-like face and twice, so one lost packet does not pass for a block. A host
// that does not accept connections at all is not tried further: no cut of the first packet changes what happens to
// the SYN.
func (p *prober) hostMatrix(ctx context.Context, host string, ips []netip.Addr) []TLSResult {
	t := p.tiers[host]
	reported := 0
	defer func() { p.emit("tls", p.planned(t)-reported, "") }() // the units of the connections that were not needed
	var res []TLSResult
	add := func(r TLSResult) {
		res = append(res, r)
		reported++
		p.logf("tls", "%s, %s, способ %s: %s", host, r.Face, r.Strategy, short(r))
	}
	skipped := func(f face, s dpi.Strategy, why string) TLSResult {
		return TLSResult{Host: host, Face: f.Name, Strategy: s.Name, Outcome: outSkipped, Detail: why}
	}
	first := p.faces[0]
	if len(ips) == 0 {
		for _, f := range p.faces {
			res = append(res, TLSResult{Host: host, Face: f.Name, Strategy: p.ladder[0].Name, Outcome: outNoAddr, Detail: noRealAddr})
		}
		p.emit("tls", 0, host+": "+noRealAddr)
		return res
	}

	var seq []string
	var plain TLSResult
	for i := 0; i < 2 && !over(ctx); i++ {
		a := p.page(ctx, host, ips, first, p.ladder[0])
		seq = append(seq, a.Outcome)
		if plain.Outcome != outOK {
			plain = a
		}
	}
	if len(seq) == 0 {
		plain = skipped(first, p.ladder[0], outOfTime)
	}
	plain.Attempts = seq
	add(plain)
	plainWorks := len(seq) == 2 && seq[0] == outOK && seq[1] == outOK
	unreachable := len(seq) == 2 && connectFail(seq[0]) && connectFail(seq[1])

	list := p.shuffled(host, p.attempts(t, plainWorks))
	for i, a := range list {
		switch {
		case unreachable:
			add(skipped(a.f, a.s, "the address does not accept connections"))
		case over(ctx):
			add(skipped(a.f, a.s, outOfTime))
		default:
			add(p.page(ctx, host, ips, a.f, a.s))
		}
		// The ordinary connection again between the strategies: if it has changed, the filter remembers this computer,
		// and the failures around it are not the strategies' own.
		if !unreachable && again(i, len(list)) {
			var r TLSResult
			if over(ctx) {
				r = skipped(first, p.ladder[0], outOfTime)
			} else {
				r = p.page(ctx, host, ips, first, p.ladder[0])
			}
			r.Again = true
			add(r)
		}
	}
	return res
}

func connectFail(o string) bool { return o == outConnTimeout || o == outRefused }

// short is the progress-line form of a result.
func short(r TLSResult) string {
	switch r.Outcome {
	case outOK:
		return fmt.Sprintf("открылось (%d мс)", r.TTFBMs)
	case outStall:
		return "открылось и оборвалось"
	}
	return "не открылось (" + outcomeCode[r.Outcome] + ")"
}

// best is the cheapest (strategy, face) of the ladder that worked for host.
func (p *prober) best(res []TLSResult, host string) (dpi.Strategy, face, bool) {
	for _, s := range p.ladder {
		for _, f := range faces {
			for _, r := range res {
				if r.Host == host && r.Strategy == s.Name && r.Face == f.Name && r.Outcome == outOK {
					return s, f, true
				}
			}
		}
	}
	return dpi.Strategy{}, face{}, false
}

// SpeedResult is a download on the best strategy found for the host.
type SpeedResult struct {
	Control bool `json:"control"`
	TLSResult
}

func (p *prober) speed(ctx context.Context, t speedTarget, ips []netip.Addr, matrix []TLSResult) SpeedResult {
	s, f, ok := p.best(matrix, t.Host)
	if t.Control {
		s, f, ok = p.ladder[0], faces[0], true // the control host is not in the matrix: plain is the honest baseline
	}
	if !ok {
		return SpeedResult{t.Control, TLSResult{Host: t.Host, Outcome: outSkipped, Detail: "no strategy opened this host"}}
	}
	if len(ips) == 0 {
		return SpeedResult{t.Control, TLSResult{Host: t.Host, Strategy: s.Name, Face: f.Name, Outcome: outNoAddr}}
	}
	r := p.fetch(ctx, fetchReq{Host: t.Host, Path: t.Path, IPs: ips, Face: f, Strat: s, Limit: speedLimit, Total: speedTime, Idle: speedTime, Partial: true})
	p.logf("speed", "Скорость %s: %s, %d кбит/с", t.Host, short(r), r.Kbps)
	return SpeedResult{t.Control, r}
}
