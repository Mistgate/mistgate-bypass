// Package dpitest is a stand-in for the filter of a network, for tests: a TCP proxy on loopback between a client and
// a server that, like a filter on the path, looks at the first bytes of a connection and either lets it through or
// drops it. What it looks at is a predicate, and each predicate models one behaviour that was measured on a real
// network or is known for a type of filter, so that a test can ask which strategies of package dpi get through.
//
// Loopback hides what a path shows: the reader of a socket gets bytes, not the TCP segments they came in. So the
// filter is told how the client's first flight was cut: Try announces the plan of the strategy (cut points, urgent
// bytes), and the predicates work on that, as a path with a 1500-byte MTU would carry it. The filter reads the bytes
// from the socket too, the urgent byte inline as on the wire, and fails the test if they are not the ones announced.
// Pauses between pieces are not modelled (a filter that reassembles waits for them), and pieces sent with a low TTL
// arrive, in order, like any other: loopback drops nothing. The one exception is the decoy of a "fake" plan, which
// means nothing if it arrives: Try leaves it off the wire and only the model has it, as a segment that the filter
// sees and the server does not.
package dpitest

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mistgate-bypass/dpi"
)

// mss is the payload of one segment on a 1500-byte MTU: a longer piece reaches the filter as several segments.
const mss = 1460

// Segment is one TCP segment of the first flight.
type Segment struct {
	Data   []byte
	Urgent bool // sent with the URG flag; Data is the one urgent byte
	Off    int  // place in the stream; it counts only in a flight that has a lost segment
	Lost   bool // gets past the filter and not to the server: its bytes are sent again later
}

// Flight is the first flight of a connection as a path carries it: its segments, in the order they were sent.
type Flight struct{ Segments []Segment }

// Urgent says what a filter makes of an urgent byte.
type Urgent int

const (
	// OutOfBand: not in the stream, as at the end of a connection: what the server's TCP hands up, and what a
	// reader of a loopback socket gets unless it asks for the byte inline.
	OutOfBand Urgent = iota
	// Inline: ordinary payload, as for a filter that does not look at the flag. On the wire it is: the byte takes its
	// place in the sequence between the pieces around it.
	Inline
)

// reassembled is the segments as they make the stream up: the first copy of every place, in the order of places.
// That is how a filter on the path puts them together, and, without the lost ones, how the server's TCP does. A
// flight that lost nothing is its segments as they are.
func (f Flight) reassembled(lost bool) []Segment {
	if !slices.ContainsFunc(f.Segments, func(s Segment) bool { return s.Lost }) {
		return f.Segments
	}
	var out []Segment
	for _, s := range f.Segments {
		if (lost || !s.Lost) && !slices.ContainsFunc(out, func(o Segment) bool { return o.Off == s.Off }) {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b Segment) int { return a.Off - b.Off })
	return out
}

// server is the stream the server's TCP has.
func (f Flight) server(u Urgent) []byte { return Flight{f.reassembled(false)}.stream(u) }

// pieces returns the payload of each segment as the filter reads them: urgent segments are left out or kept.
func (f Flight) pieces(u Urgent) [][]byte {
	var out [][]byte
	for _, s := range f.reassembled(true) {
		if !s.Urgent || u == Inline {
			out = append(out, s.Data)
		}
	}
	return out
}

func (f Flight) stream(u Urgent) []byte { return bytes.Join(f.pieces(u), nil) }

// A Predicate says whether the filter takes the connection for one to drop.
type Predicate func(Flight) bool

// An Action is what the filter does to a connection its predicate matched.
type Action int

const (
	// Silence holds the connection open and passes nothing on: the client waits for a reply that never comes.
	Silence Action = iota
	// Reset answers with a TCP reset.
	Reset
)

// Never matches nothing: a path that filters nothing.
var Never Predicate = func(Flight) bool { return false }

// NameInFirstSegment matches when a name is wholly inside the first TCP segment: a filter that looks at one packet.
func NameInFirstSegment(names ...string) Predicate {
	return func(f Flight) bool {
		return len(f.Segments) > 0 && !f.Segments[0].Urgent && containsName(f.Segments[0].Data, names)
	}
}

// NameInOneRecord matches when a name is wholly inside one TLS record of the reassembled stream: a filter that
// puts the TCP segments back together however many there are, but reads each TLS record on its own.
func NameInOneRecord(u Urgent, names ...string) Predicate {
	return func(f Flight) bool {
		s := f.stream(u)
		for len(s) >= 5 && s[0] == 0x16 && s[1] == 3 {
			n := int(s[3])<<8 | int(s[4])
			rec := s[5:]
			if len(rec) > n {
				rec = rec[:n]
			}
			if containsName(rec, names) {
				return true
			}
			if len(s) < 5+n {
				break
			}
			s = s[5+n:]
		}
		return false
	}
}

// minFirstRecord is the least a first record can hold for the next predicate to take it for a ClientHello: the
// handshake header, the version, the random and the length of the session id.
// ponytail: one guess for the whole class of filters that give up on a short first record; an exact bound only
// matters to a strategy that cuts the first record into pieces of 40 bytes or so.
const minFirstRecord = 4 + 2 + 32 + 1

// NameInFirstSegments matches when a name is in the handshake that the first n segments make together, TLS records
// put back together as well, and nothing past them is read: a filter that gives up after n packets. A first record
// too short to start a ClientHello ends the look at once.
func NameInFirstSegments(n int, u Urgent, names ...string) Predicate {
	return func(f Flight) bool {
		p := f.pieces(u)
		if len(p) > n {
			p = p[:n]
		}
		w := bytes.Join(p, nil)
		if len(w) < 5 || int(w[3])<<8|int(w[4]) < minFirstRecord {
			return false
		}
		return containsName(handshake(w), names)
	}
}

// NameByAddress matches every connection to a name, however its first flight is cut and whatever goes ahead of it:
// a block on the address, which the filter knows the name stands for.
func NameByAddress(names ...string) Predicate {
	return func(f Flight) bool { return containsName(handshake(f.server(OutOfBand)), names) }
}

// FirstHello matches when a name is in the first ClientHello of the connection: a filter that puts the TCP segments
// and the TLS records back together, drops the urgent byte, decides on the first ClientHello it sees and looks no
// further. A connection that does not start with one is not its business. No way of cutting the real ClientHello
// gets past it; only something else going first does.
func FirstHello(names ...string) Predicate {
	return func(f Flight) bool {
		h := handshake(f.stream(OutOfBand))
		if len(h) < 4 || h[0] != 1 {
			return false
		}
		return containsName(h[:min(len(h), 4+int(h[1])<<16+int(h[2])<<8+int(h[3]))], names)
	}
}

// handshake puts the payloads of the TLS records at the start of s together.
func handshake(s []byte) []byte {
	var out []byte
	for len(s) >= 5 && s[0] == 0x16 && s[1] == 3 {
		n := int(s[3])<<8 | int(s[4])
		if len(s) < 5+n {
			return append(out, s[5:]...)
		}
		out = append(out, s[5:5+n]...)
		s = s[5+n:]
	}
	return out
}

func containsName(b []byte, names []string) bool {
	b = bytes.ToLower(b)
	for _, n := range names {
		if bytes.Contains(b, []byte(strings.ToLower(n))) {
			return true
		}
	}
	return false
}

// announced is what the client tells the filter about the connection it is about to open.
type announced struct {
	flight  Flight
	verdict chan Action // gets the action when the filter drops the connection
}

// Filter is the proxy. It listens on loopback and forwards what its predicate lets through to the server.
type Filter struct {
	ln       net.Listener
	upstream string
	pred     Predicate
	act      Action

	accepted atomic.Int64 // connections the filter has taken
	active   atomic.Int64 // of those, the ones it still serves
	delay    atomic.Int64 // nanoseconds the server's first reply is held back
	after    atomic.Int64 // bytes of the server that pass before the action; 0: the action comes at once
	chunk    atomic.Int64 // bytes of the server passed on at a time; 0: as they come
	pause    atomic.Int64 // nanoseconds between two chunks
	stop     chan struct{}

	mu      sync.Mutex
	flights map[string]*announced // by the client's address
	conns   map[net.Conn]struct{}
	errs    []string
	refused map[string]int // errors of Accept, and how often each came
	wg      sync.WaitGroup
}

// acceptPause keeps a listener that fails every time from taking a whole processor.
const acceptPause = 10 * time.Millisecond

// New starts a filter in front of the server at upstream. It stops with the test.
func New(t testing.TB, upstream string, pred Predicate, act Action) *Filter {
	t.Helper()
	ln, err := listen()
	if err != nil {
		t.Fatal(err)
	}
	return start(t, ln, upstream, pred, act)
}

func start(t testing.TB, ln net.Listener, upstream string, pred Predicate, act Action) *Filter {
	f := &Filter{ln: ln, upstream: upstream, pred: pred, act: act, stop: make(chan struct{}),
		flights: map[string]*announced{}, conns: map[net.Conn]struct{}{}, refused: map[string]int{}}
	f.wg.Add(1)
	go f.accept()
	t.Cleanup(func() {
		close(f.stop)
		ln.Close()
		f.mu.Lock()
		for c := range f.conns {
			c.Close()
		}
		f.mu.Unlock()
		f.wg.Wait()
		for e, n := range f.refused { // not a failure in itself: the test may not have needed that connection
			t.Logf("dpitest: accept, %d times: %s", n, e)
		}
		for _, e := range f.errs {
			t.Error(e)
		}
	})
	return f
}

// listen opens the listening socket of a filter. The urgent byte is read as the payload it is on the wire, so that
// what arrives can be checked against the plan; the option is set here, on the listener, because a connection that
// is given it only after it has been accepted may be given it too late (see urgentInline).
func listen() (net.Listener, error) {
	lc := net.ListenConfig{Control: urgentInline}
	return lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
}

// Addr is where clients connect.
func (f *Filter) Addr() string { return f.ln.Addr().String() }

// Accepted is how many connections the filter has taken since it started.
func (f *Filter) Accepted() int { return int(f.accepted.Load()) }

// Active is how many of them it still holds open: a client that has closed its end is gone from the count once the
// filter has noticed, so a test of cancellation can wait for it to reach zero.
func (f *Filter) Active() int { return int(f.active.Load()) }

// SetDelay holds back the first reply of the server for d, as a slow site does. It applies to the connections that
// are let through, from the next one on.
func (f *Filter) SetDelay(d time.Duration) { f.delay.Store(int64(d)) }

// SetAfter makes the filter let the connections its predicate matches begin: n bytes of the server's answer, the
// handshake among them, reach the client, and only then comes the action. A path that carries the start of a large
// answer and drops the rest. It applies from the next connection on; 0 is a filter that acts on the first flight.
func (f *Filter) SetAfter(n int) { f.after.Store(int64(n)) }

// SetPace passes the server's answer on n bytes at a time with a pause after each, as a slow line does.
func (f *Filter) SetPace(n int, pause time.Duration) {
	f.pause.Store(int64(pause))
	f.chunk.Store(int64(n))
}

// Announce tells the filter how the client that has just connected from local is about to send its first flight,
// for a client that sends it with dpi.Execute instead of through Try. It must be called before the first byte is
// written; the filter then reads and checks the bytes as it does for Try.
func (f *Filter) Announce(local net.Addr, p dpi.Plan) {
	e := &announced{flight: flightOf(p), verdict: make(chan Action, 1)}
	f.mu.Lock()
	f.flights[local.String()] = e
	f.mu.Unlock()
}

func (f *Filter) fail(format string, a ...any) {
	f.mu.Lock()
	f.errs = append(f.errs, "dpitest: "+fmt.Sprintf(format, a...))
	f.mu.Unlock()
}

// accept takes connections until the listener is closed. After any other error it goes on: the connections that come
// later must not be left waiting for an answer. (Go itself asks again when a client has gone before it was accepted;
// what comes here is something else, and the log of the test says what.)
func (f *Filter) accept() {
	defer f.wg.Done()
	for {
		c, err := f.ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			f.mu.Lock()
			f.refused[err.Error()]++
			f.mu.Unlock()
			select {
			case <-time.After(acceptPause):
			case <-f.stop:
				return
			}
			continue
		}
		f.mu.Lock()
		f.conns[c] = struct{}{}
		f.mu.Unlock()
		f.accepted.Add(1)
		f.active.Add(1)
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			defer f.active.Add(-1)
			defer c.Close()
			f.handle(c)
		}()
	}
}

func (f *Filter) handle(c net.Conn) {
	c.SetDeadline(time.Now().Add(30 * time.Second))
	flight, e, err := f.readFlight(c)
	if err != nil {
		return // the client went away before it said anything
	}
	hit, after := f.pred(flight), f.after.Load()
	if !hit || after > 0 {
		up, err := net.Dial("tcp", f.upstream)
		if err != nil {
			f.fail("upstream: %v", err)
			return
		}
		defer up.Close()
		// The server gets what its TCP would hand up: the urgent byte does not reach it.
		if _, err := up.Write(flight.server(OutOfBand)); err != nil {
			return
		}
		gone := make(chan struct{})
		go func() { io.Copy(up, c); up.Close(); close(gone) }()
		if d := time.Duration(f.delay.Load()); d > 0 {
			select {
			case <-time.After(d):
			case <-f.stop:
				return
			}
		}
		var from io.Reader = up
		if hit {
			from = io.LimitReader(up, after)
		}
		n, err := f.pass(c, from)
		switch {
		case !hit || err != nil || n < after: // the whole answer went through, or one side left
		case f.act == Reset:
			c.(*net.TCPConn).SetLinger(0)
		default: // held open, and nothing more is passed on
			<-gone
		}
		return
	}
	if e != nil {
		e.verdict <- f.act // before the reset, so that a client that sees it can tell why
	}
	if f.act == Reset {
		c.(*net.TCPConn).SetLinger(0)
		return
	}
	io.Copy(io.Discard, c)
}

// pass copies the server's answer to the client at the pace of SetPace.
func (f *Filter) pass(c io.Writer, from io.Reader) (n int64, err error) {
	chunk := f.chunk.Load()
	if chunk <= 0 {
		return io.Copy(c, from)
	}
	for {
		k, err := io.CopyN(c, from, chunk)
		if n += k; err != nil {
			if err == io.EOF {
				err = nil
			}
			return n, err
		}
		select {
		case <-time.After(time.Duration(f.pause.Load())):
		case <-f.stop:
			return n, net.ErrClosed
		}
	}
}

// readFlight reads the client's first flight. With an announcement it reads as many bytes as the plan sends,
// urgent ones included, and checks them against it; without one the first TLS record is taken as one segment.
func (f *Filter) readFlight(c net.Conn) (Flight, *announced, error) {
	first := make([]byte, 1)
	if err := readFull(c, first); err != nil {
		return Flight{}, nil, err
	}
	// The announcement is for this connection only: a later one that gets the same port must not inherit it.
	f.mu.Lock()
	e := f.flights[c.RemoteAddr().String()]
	delete(f.flights, c.RemoteAddr().String())
	f.mu.Unlock()
	if e != nil {
		want := e.flight.server(Inline)
		got := make([]byte, len(want))
		got[0] = first[0]
		if err := readFull(c, got[1:]); err != nil {
			return Flight{}, nil, err
		}
		if !bytes.Equal(got, want) {
			f.fail("the socket delivered %d bytes that are not the %d the plan sends", len(got), len(want))
		}
		return e.flight, e, nil
	}
	got := first
	if first[0] == 0x16 {
		hdr := make([]byte, 4)
		if err := readFull(c, hdr); err != nil {
			return Flight{}, nil, err
		}
		body := make([]byte, int(hdr[2])<<8|int(hdr[3]))
		if err := readFull(c, body); err != nil {
			return Flight{}, nil, err
		}
		got = append(append(got, hdr...), body...)
	}
	return Flight{[]Segment{{Data: got}}}, nil, nil
}

// readFull is io.ReadFull for a socket that has had urgent data. A reader that sleeps on such a socket on Linux
// can miss the wake-up for bytes that are already queued (seen under load, in both modes of urgent data); one that
// looks again every 20 ms finds them. It gives up after 30 s, as the connection does.
func readFull(c net.Conn, b []byte) error {
	end := time.Now().Add(30 * time.Second)
	defer c.SetReadDeadline(end)
	for len(b) > 0 {
		c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		n, err := c.Read(b)
		b = b[n:]
		var ne net.Error
		if err != nil && !(errors.As(err, &ne) && ne.Timeout()) {
			return err
		}
		if time.Now().After(end) {
			return os.ErrDeadlineExceeded
		}
	}
	return nil
}

// Outcome is what a client saw of a connection through the filter.
type Outcome string

const (
	Opened   Outcome = "opened"   // the handshake and a request went through
	Silenced Outcome = "silenced" // the filter held the connection and the client got nothing
	Resetted Outcome = "reset"    // the filter reset the connection
)

// Try makes a TLS connection through the filter, sending its first flight as strategy s says, and does a request.
// cfg gives the server name and the size of the ClientHello; the server's certificate is not checked. The error is
// for what neither the filter nor the server explains.
func (f *Filter) Try(s dpi.Strategy, cfg *tls.Config) (Outcome, error) {
	raw, err := net.DialTimeout("tcp", f.Addr(), 5*time.Second)
	if err != nil {
		return "", err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(15 * time.Second))
	e := &announced{verdict: make(chan Action, 1)}
	key := raw.LocalAddr().String()
	defer func() {
		f.mu.Lock()
		delete(f.flights, key)
		f.mu.Unlock()
	}()
	c := cfg.Clone()
	c.InsecureSkipVerify = true
	c.NextProtos = []string{"http/1.1"}
	tc := tls.Client(&announcer{Conn: raw, f: f, s: s, key: key, e: e}, c)
	done := make(chan error, 1)
	go func() { done <- request(tc) }()

	select {
	case err := <-done:
		select { // a reset can reach the client before the goroutine that sent it is scheduled again
		case a := <-e.verdict:
			if a == Reset && err != nil {
				return Resetted, nil
			}
		default:
		}
		if err != nil {
			return "", err
		}
		return Opened, nil
	case a := <-e.verdict:
		if a == Reset {
			if err := <-done; err == nil {
				return "", errors.New("the filter reset the connection and the request still went through")
			}
			return Resetted, nil
		}
		select {
		case err := <-done:
			return "", fmt.Errorf("the filter went silent and the client still got an answer (%v)", err)
		case <-time.After(100 * time.Millisecond): // the client has had its chance to hear something
		}
		raw.Close()
		<-done
		return Silenced, nil
	}
}

func request(tc *tls.Conn) error {
	if err := tc.Handshake(); err != nil {
		return err
	}
	if _, err := io.WriteString(tc, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	body, _ := io.ReadAll(tc)
	if !bytes.HasSuffix(body, []byte("pong")) {
		return fmt.Errorf("response %q", body)
	}
	return nil
}

// announcer tells the filter how the first write is about to be cut, then sends it that way, as dpi.FirstWrite
// does, but for the decoy.
type announcer struct {
	net.Conn // the *net.TCPConn
	f        *Filter
	s        dpi.Strategy
	key      string
	e        *announced
	done     bool
}

func (a *announcer) Write(b []byte) (int, error) {
	if a.done {
		return a.Conn.Write(b)
	}
	a.done = true
	p := a.s.Plan(b)
	a.e.flight = flightOf(p)
	a.f.mu.Lock()
	a.f.flights[a.key] = a.e
	a.f.mu.Unlock()
	// Loopback drops nothing: a decoy sent here would reach the server, so it stays in the model.
	for i := range p {
		if p[i].Fake != nil {
			p[i].Fake, p[i].TTL = nil, 0
		}
	}
	if err := dpi.Execute(a.Conn.(*net.TCPConn), p); err != nil {
		return 0, err
	}
	return len(b), nil
}

// flightOf is how a path carries the writes of a plan: a write longer than a segment goes as several.
func flightOf(p dpi.Plan) Flight {
	var fl Flight
	var again []Segment // the retransmissions, after everything else
	off := 0
	split := func(to *[]Segment, b []byte, lost bool) {
		data := bytes.Clone(b) // crypto/tls reuses its buffer once the write returns
		for at := 0; at < len(data); at += mss {
			*to = append(*to, Segment{Data: data[at:min(at+mss, len(data))], Off: off + at, Lost: lost})
		}
	}
	for _, c := range p {
		switch {
		case c.OOB:
			fl.Segments = append(fl.Segments, Segment{Data: bytes.Clone(c.Data), Urgent: true, Off: off})
		case c.Fake != nil:
			split(&fl.Segments, c.Fake, true)
			split(&again, c.Data, false)
		default:
			split(&fl.Segments, c.Data, false)
		}
		off += len(c.Data)
	}
	fl.Segments = append(fl.Segments, again...)
	return fl
}
