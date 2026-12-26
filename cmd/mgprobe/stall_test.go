package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mistgate-bypass/dpi"
	"github.com/mistgate/mistgate-bypass/dpitest"
)

// stallStand is two providers behind one filter that cuts the connections pred matches after 20 KiB: OVH stopped in the
// hosting check, DataPacket gave its whole file.
func stallStand(t *testing.T, pred dpitest.Predicate) (*prober, []BigResult, map[string][]netip.Addr) {
	srv, roots := tlsServer(t, false)
	flt := dpitest.New(t, srv.Listener.Addr().String(), pred, dpitest.Silence)
	flt.SetAfter(20 << 10)
	ap := netip.MustParseAddrPort(flt.Addr())
	p := testProber(int(ap.Port()), roots)
	p.handshake, p.response, p.stallIdle = 2*time.Second, 2*time.Second, 400*time.Millisecond
	p.ladder = slices.DeleteFunc(p.ladder, func(s dpi.Strategy) bool { return s.Num != 1 && s.Num != 2 && s.Num != 3 })
	big := []BigResult{
		{Provider: "DataPacket", URL: "https://whole.example.com/ok", TLS: "1.3", Outcome: outOK, End: "limit"},
		{Provider: "OVH", URL: "https://cut.example.com/ok", TLS: "1.3", Outcome: outOK, End: "idle-timeout", Bytes: 16 << 10, Freeze: true},
	}
	return p, big, map[string][]netip.Addr{"whole.example.com": loopback, "cut.example.com": loopback}
}

func TestStalls(t *testing.T) {
	t.Run("one strategy helps", func(t *testing.T) { // 2 cuts the TLS record, 3 only the TCP stream
		p, big, addrs := stallStand(t, dpitest.NameInOneRecord(dpitest.OutOfBand, "cut.example.com"))
		rep := p.stalls(context.Background(), big, addrs)
		if rep.Frozen != 1 || rep.Control == nil || rep.Control.Provider != "DataPacket" || !rep.Control.helps() || len(rep.Tries) != 3 {
			t.Fatalf("%+v", rep)
		}
		for i, good := range []int{0, 3, 0} {
			r := rep.Tries[i]
			if r.Good != good || r.Tries != 3 {
				t.Errorf("%s: %d of %d, want %d of 3", r.Strategy, r.Good, r.Tries, good)
			}
			for k, n := range r.Bytes {
				if good == 0 && (n != 20<<10 || r.Ends[k] != "idle-timeout") || good > 0 && (n < stallLimit || r.Ends[k] != "limit") {
					t.Errorf("%s: %d bytes, %s", r.Strategy, n, r.Ends[k])
				}
			}
		}
		l := stallLines(rep)
		if len(l) != 1 || !strings.Contains(l[0], "OVH: помогли способы "+rep.Tries[1].Strategy+" (3 из 3); не помогли 1. Без обхода 0 из 3.") {
			t.Errorf("%q", l)
		}
	})
	t.Run("nothing stops now", func(t *testing.T) {
		p, big, addrs := stallStand(t, dpitest.Never)
		if l := stallLines(p.stalls(context.Background(), big, addrs)); len(l) != 1 || !strings.Contains(l[0], "вывода нет, при повторе файл скачался и без обхода") {
			t.Errorf("%q", l)
		}
	})
	t.Run("the control stops too", func(t *testing.T) {
		p, big, addrs := stallStand(t, dpitest.NameByAddress("example.com"))
		if l := stallLines(p.stalls(context.Background(), big, addrs)); len(l) != 1 || !strings.Contains(l[0], "вывода нет, контрольная загрузка (DataPacket) прошла 0 из 3") {
			t.Errorf("%q", l)
		}
	})
	t.Run("nothing to ask or to compare with", func(t *testing.T) {
		p, big, addrs := stallStand(t, dpitest.Never)
		if rep := p.stalls(context.Background(), big[:1], addrs); rep.Frozen != 0 || len(rep.Tries) != 0 || p.dialled().TCP != 0 {
			t.Errorf("%+v", rep)
		}
		rep := p.stalls(context.Background(), big[1:], addrs)
		if l := stallLines(rep); rep.Frozen != 1 || len(rep.Tries) != 0 || p.dialled().TCP != 0 || !strings.Contains(l[0], "сравнить не с чем") {
			t.Errorf("%+v %q", rep, l)
		}
	})
	t.Run("the control loses one", func(t *testing.T) { // it is asked on until it is settled, though the strategies are
		cut, whole := dpitest.NameByAddress("cut.example.com"), dpitest.NameByAddress("whole.example.com")
		var asked atomic.Int64
		p, big, addrs := stallStand(t, func(f dpitest.Flight) bool { return cut(f) || whole(f) && asked.Add(1) == 1 })
		rep := p.stalls(context.Background(), big, addrs)
		if rep.Control.Good != 3 || rep.Control.Tries != 4 || rep.Tries[0].Tries != 3 {
			t.Errorf("control %+v, plain %+v", rep.Control, rep.Tries[0])
		}
		if l := stallLines(rep); strings.Contains(l[0], "вывода нет") {
			t.Errorf("%q", l)
		}
	})
	t.Run("a part of the file is not the file", func(t *testing.T) {
		srv, roots := tlsServer(t, false)
		flt := dpitest.New(t, srv.Listener.Addr().String(), dpitest.Never, dpitest.Silence)
		flt.SetPace(1<<10, 100*time.Millisecond)
		p := testProber(int(netip.MustParseAddrPort(flt.Addr()).Port()), roots)
		p.handshake, p.response = 3*time.Second, 3*time.Second
		at, _ := spotOf(BigResult{Provider: "OVH", URL: "https://example.com/ok", TLS: "1.3"}, map[string][]netip.Addr{testHost: loopback})
		at.req.Total = time.Second
		var slow, short StallTry
		p.stallTry(context.Background(), at, plainStrategy(p), &slow)
		flt.SetPace(0, 0)
		at.req.Path = "/pong"
		p.stallTry(context.Background(), at, plainStrategy(p), &short)
		if slow.Good != 0 || slow.Tries != 1 || slow.Ends[0] != "timeout" || short.Good != 0 || short.Tries != 1 || short.Ends[0] != "eof" {
			t.Errorf("slow %+v, short %+v", slow, short)
		}
	})
	t.Run("one record takes longer than the silence", func(t *testing.T) {
		for _, h2 := range []bool{false, true} {
			srv, roots := tlsServer(t, h2)
			flt := dpitest.New(t, srv.Listener.Addr().String(), dpitest.Never, dpitest.Silence)
			flt.SetPace(2<<10, 50*time.Millisecond) // 16 KB in 400 ms, 64 in 1.6 s
			p := testProber(int(netip.MustParseAddrPort(flt.Addr()).Port()), roots)
			p.handshake, p.response, p.stallIdle = 3*time.Second, 3*time.Second, 250*time.Millisecond
			at, _ := spotOf(BigResult{Provider: "OVH", URL: "https://example.com/ok", TLS: "1.3"}, map[string][]netip.Addr{testHost: loopback})
			var slow StallTry
			if p.stallTry(context.Background(), at, plainStrategy(p), &slow); slow.Good != 1 {
				t.Errorf("h2=%v: %+v", h2, slow)
			}
		}
	})
	t.Run("out of time", func(t *testing.T) {
		p, big, addrs := stallStand(t, dpitest.NameByAddress("cut.example.com"))
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer cancel()
		rep := p.stalls(ctx, big, addrs)
		for _, r := range rep.Tries {
			if r.settled() {
				t.Errorf("settled: %+v", r)
			}
		}
		if slices.ContainsFunc(stallLines(rep), func(s string) bool { return !strings.Contains(s, "не хватило времени") }) {
			t.Errorf("%q", stallLines(rep))
		}
	})
}

// The server is asked for the bytes that are read and no more, and a run that was interrupted keeps no comparison.
func TestStallAsksForLittle(t *testing.T) {
	var asked atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.Header.Get("Range"))
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(make([]byte, 300<<10)))
	}))
	t.Cleanup(srv.Close)
	p := testProber(portOf(srv.Listener.Addr()), testRoots(srv))
	at, ok := spotOf(BigResult{Provider: "OVH", URL: "https://example.com/ok", TLS: "1.2"}, map[string][]netip.Addr{testHost: loopback})
	var row StallTry
	if !ok || !p.stallTry(context.Background(), at, plainStrategy(p), &row) || row.Good != 1 || row.Bytes[0] < stallLimit || asked.Load() != "bytes=0-65535" {
		t.Errorf("%v %+v, asked for %v", ok, row, asked.Load())
	}

	rep := &Report{Stall: StallReport{Frozen: 1, Control: &row, Tries: []StallTry{row}}}
	voidAfter(rep, 0)
	if rep.Stall.Control != nil || rep.Stall.Tries != nil {
		t.Errorf("after an interruption: %+v", rep.Stall)
	}
}

// oneWriteServer answers with the headers and 300 KB in one write, so that the headers are in a TLS record of 16 KB.
func oneWriteServer(t *testing.T) (port int, roots *x509.CertPool) {
	srv, roots := tlsServer(t, false)
	cfg := srv.TLS.Clone()
	cfg.DynamicRecordSizingDisabled, cfg.NextProtos = true, []string{"http/1.1"}
	return rawServer(t, func(c net.Conn) {
		tc := tls.Server(c, cfg)
		if tc.Handshake() != nil {
			return
		}
		tc.Read(make([]byte, 4<<10))
		tc.Write(append([]byte("HTTP/1.1 200 OK\r\nContent-Length: 307200\r\n\r\n"), make([]byte, 300<<10)...))
		io.Copy(io.Discard, tc)
	}), roots
}

// A download that stops inside the first TLS record shows neither headers nor body, and is a stop all the same; a server
// that is silent after the handshake is not.
func TestBigFileStopsInTheFirstRecord(t *testing.T) {
	port, roots := oneWriteServer(t)
	flt := dpitest.New(t, fmt.Sprintf("127.0.0.1:%d", port), dpitest.NameByAddress(testHost), dpitest.Silence)
	p := testProber(int(netip.MustParseAddrPort(flt.Addr()).Port()), roots)
	p.handshake, p.response = 2*time.Second, time.Second
	for after, frozen := range map[int]bool{12 << 10: true, 3 << 10: false} {
		flt.SetAfter(after)
		for _, r := range p.bigFile(context.Background(), bigFile{"OVH", []string{"https://example.com/ok"}}, map[string][]netip.Addr{testHost: loopback}) {
			if r.Freeze != frozen || frozen && (r.Outcome != outOK || r.came() != int64(after)) || !frozen && r.Outcome != outSilence {
				t.Errorf("after %d: %+v", after, r)
			}
		}
	}
}

// What the server sends in the handshake is not the start of an answer, however long its certificates are.
func TestBigFileLongHandshakeIsNotAStop(t *testing.T) {
	srv, roots := tlsServer(t, false)
	cfg := srv.TLS.Clone()
	cert := srv.TLS.Certificates[0]
	for n := 0; n < 10<<10; n += len(cert.Certificate[0]) {
		cert.Certificate = append(cert.Certificate[:len(cert.Certificate):len(cert.Certificate)], cert.Certificate[0])
	}
	cfg.Certificates, cfg.NextProtos = []tls.Certificate{cert}, []string{"http/1.1"}
	p := testProber(rawServer(t, func(c net.Conn) {
		tc := tls.Server(c, cfg)
		if tc.Handshake() == nil {
			io.Copy(io.Discard, tc)
		}
	}), roots)
	p.handshake, p.response = 2*time.Second, 500*time.Millisecond
	for _, r := range p.bigFile(context.Background(), bigFile{"OVH", []string{"https://example.com/ok"}}, map[string][]netip.Addr{testHost: loopback}) {
		if r.Freeze || r.Outcome != outSilence || r.Wire < freezeFrom {
			t.Errorf("%+v", r)
		}
	}
}

// A connection that is reset inside the first record, however late, was not left silent. After a GOAWAY http2 gives an
// error of its own in place of the reset.
func TestBigFileLateResetIsNotAStop(t *testing.T) {
	srv, roots := tlsServer(t, true)
	const response = 2 * time.Second
	p := testProber(rawServer(t, func(c net.Conn) {
		defer c.Close()
		tc := tls.Server(c, srv.TLS.Clone())
		if tc.Handshake() != nil {
			return
		}
		tc.Write([]byte{0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 8, 7, 0, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 0}) // SETTINGS, GOAWAY
		c.Write(append([]byte{23, 3, 3, 0x40, 0}, make([]byte, 12<<10)...))                                        // the start of a record of 16 KB
		time.Sleep(response * 95 / 100)
		c.(*net.TCPConn).SetLinger(0)
	}), roots)
	p.handshake, p.response = 2*time.Second, response
	for _, r := range p.bigFile(context.Background(), bigFile{"OVH", []string{"https://example.com/ok"}}, map[string][]netip.Addr{testHost: loopback}) {
		if r.Freeze || r.Outcome == outOK || r.Outcome == outSilence || r.Wire < 12<<10 {
			t.Errorf("%+v", r)
		}
	}
}

// On a slow line the TLS record with the headers takes longer than the wait for an answer. It is waited for while its
// bytes come, and when the time for everything runs out before it is whole, that is not a stop.
func TestBigFileSlowFirstRecord(t *testing.T) {
	port, roots := oneWriteServer(t)
	srv, h2roots := tlsServer(t, true)
	slow := func(upstream string, roots *x509.CertPool, total time.Duration) TLSResult {
		flt := dpitest.New(t, upstream, dpitest.Never, dpitest.Silence)
		flt.SetPace(2<<10, 100*time.Millisecond) // 16 KB in 800 ms
		p := testProber(int(netip.MustParseAddrPort(flt.Addr()).Port()), roots)
		p.handshake, p.response = 3*time.Second, 500*time.Millisecond
		at, _ := spotOf(BigResult{Provider: "OVH", URL: "https://example.com/ok", TLS: "1.3"}, map[string][]netip.Addr{testHost: loopback})
		at.req.Strat, at.req.Limit, at.req.Total = plainStrategy(p), 20<<10, total
		return p.fetch(context.Background(), at.req)
	}
	one := fmt.Sprintf("127.0.0.1:%d", port)
	if r := slow(one, roots, 4*time.Second); r.Outcome != outOK || r.End != "limit" || r.TTFBMs < 500 {
		t.Errorf("%+v", r)
	}
	if r := slow(one, roots, 100*time.Millisecond); r.Hidden || r.Wire < freezeFrom || r.Outcome != outSilence {
		t.Errorf("out of time: %+v", r)
	}
	// Over HTTP/2 the body is read frame by frame, and none of them may be longer than a record.
	if r := slow(srv.Listener.Addr().String(), h2roots, 4*time.Second); r.Outcome != outOK || r.End != "limit" {
		t.Errorf("h2: %+v", r)
	}
}

// Three of five is help, whatever the order, and two of five is not.
func TestStallVerdict(t *testing.T) {
	for _, tc := range []struct {
		good, tries    int
		helps, settled bool
	}{{3, 3, true, true}, {3, 5, true, true}, {2, 5, false, true}, {0, 3, false, true}, {2, 4, false, false}, {0, 2, false, false}} {
		s := StallTry{Good: tc.good, Tries: tc.tries}
		if s.helps() != tc.helps || s.settled() != tc.settled {
			t.Errorf("%d of %d: helps %v, settled %v", tc.good, tc.tries, s.helps(), s.settled())
		}
	}
}
