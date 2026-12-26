package flow

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/mistgate/mistgate-bypass/dpi"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// Some paths let a connection begin and drop everything after the first 16 to 32 KB, so a page has opened only when
// bodyProbe bytes of it have come, or all of a shorter one. A short page therefore says nothing about such a path.
const (
	bodyProbe = 64 << 10
	// bodyShort is what a short look reads: that the server went on answering, and nothing of the rest.
	bodyShort = 1 << 10
	// bodyQuiet is the silence that means the transfer has stopped for good.
	bodyQuiet = 6 * time.Second
	// bodyTime is when a transfer that is still coming is let be: the site is slow, and it is alive.
	bodyTime = 12 * time.Second
	// answerFrom is how many bytes after the handshake are the start of an answer: more than the session tickets and the
	// settings of HTTP/2 that a server sends without having been asked. Headers that can be read are the start as well.
	answerFrom = 2 << 10
)

// fetched is what one fetch has found.
type fetched struct {
	connected bool // a connection was made at all, which is what tells a closed address from a filtered one
	opened    bool // the page came: bodyProbe bytes, all of a shorter one, or a slow one that was still coming; short: its start
	stalled   bool // the answer began, and then nothing came for bodyQuiet; a connection that was broken is not this
	full      bool // bodyProbe bytes came: the line carries a large answer
}

// fetcher is what one probe connection needs; Check makes one and shares it between its goroutines.
type fetcher struct {
	f     *Flows
	dial  func(ctx context.Context, to netip.AddrPort) (*net.TCPConn, error)
	roots *x509.CertPool
	port  uint16
	try   time.Duration // up to the start of the answer
	quiet time.Duration // bodyQuiet
	body  time.Duration // bodyTime
	sem   chan struct{} // one token per open connection
	got   atomic.Int64  // bytes read so far by the fetches that are not short
}

// fetch makes one full attempt as a browser would: connect (to the addresses in turn, until one answers its SYN),
// send the ClientHello as s says, check the certificate, GET path, read the start of the body: bodyProbe bytes, or, when
// short, bodyShort bytes within try, and then neither stalled nor full is ever said. The error is not
// returned: it holds addresses, and no caller needs more than what fetched says.
//
// ponytail: this is mgprobe's fetch without the faces, the timings and the report. Copied, not shared: mgprobe's
// types would come with it into the API of the library. One face (chrome), one GET, no speed.
func (u *fetcher) fetch(ctx context.Context, host, path string, addrs []netip.Addr, s dpi.Strategy, short bool) (r fetched) {
	select { // the wait for a token is not part of Try
	case u.sem <- struct{}{}:
		defer func() { <-u.sem }()
	case <-ctx.Done():
		return r
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	try := time.AfterFunc(u.try, cancel)
	defer try.Stop()
	var conn *net.TCPConn
	for _, a := range addrs {
		dctx, dcancel := context.WithTimeout(ctx, u.try/time.Duration(len(addrs)))
		c, err := u.dial(dctx, netip.AddrPortFrom(a, u.port))
		dcancel()
		if err == nil && c != nil {
			conn = c
			break
		}
	}
	if conn == nil {
		return r
	}
	r.connected = true
	// Whoever ends ctx (the caller, the budget, the end of Try) closes the connection, which wakes every read and write.
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()

	raw := &firstSend{Conn: conn, f: u.f, tcp: conn, s: s}
	if !short {
		raw.got = &u.got
	}
	uc := utls.UClient(raw, &utls.Config{ServerName: host, RootCAs: u.roots}, utls.HelloChrome_Auto)
	if uc.HandshakeContext(ctx) != nil {
		return r
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+path, nil)
	if err != nil {
		return r
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "identity")

	// What has come is measured on the socket and not on the answer: a TLS record of 16 KB is not in the answer before
	// its last byte, so a path that freezes inside the first one hides even the headers, and a slow line can take longer
	// than quiet to bring one.
	shaken := raw.heard.Load().bytes
	read, headers := make(chan error, 1), make(chan struct{})
	want := int64(bodyProbe)
	if short {
		want = bodyShort
	}
	go func() { read <- readPage(uc, req, want, headers) }()
	look := time.NewTicker(u.quiet / 20)
	defer look.Stop()
	answered := false   // its headers have been read
	var began time.Time // the answer; try is the time it has for that
	for {
		select {
		case err := <-read: // the end of ctx closes the connection and comes here as an error
			r.full = err == nil && !short
			r.opened = err == nil || err == io.EOF
			return r
		case <-headers:
			headers, answered = nil, true
		case <-look.C:
		}
		if short {
			continue // try ends it
		}
		last := raw.heard.Load()
		if began.IsZero() {
			if !answered && last.bytes-shaken < answerFrom || !try.Stop() {
				continue
			}
			began = time.Now()
		}
		r.stalled = time.Since(last.at) >= u.quiet
		r.opened = !r.stalled && last.at.After(began.Add(u.body)) // slow, and still coming
		if r.stalled || r.opened {
			conn.Close()
			<-read
			return r
		}
	}
}

// readPage asks for the page and reads want bytes of it: nil when they have come, io.EOF when it was shorter. It
// closes headers when the headers of the answer have come.
func readPage(uc *utls.UConn, req *http.Request, want int64, headers chan<- struct{}) (err error) {
	var resp *http.Response
	if uc.ConnectionState().NegotiatedProtocol == "h2" {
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
		return errNoAnswer
	}
	defer resp.Body.Close()
	close(headers)
	_, err = io.CopyN(io.Discard, resp.Body, want)
	return err
}

// errNoAnswer stands for whatever ended the wait for the headers: an io.EOF there is not the end of a page.
var errNoAnswer = errors.New("no answer")

// firstSend sends the first Write (for crypto/tls, the ClientHello) as the strategy says, through Flows.send, so that
// Config.OnSend hears of it as of any connection of the ladder. The rest goes as it is. It embeds the interface and not
// the *net.TCPConn: the latter's ReadFrom would get round Write.
type firstSend struct {
	net.Conn
	f    *Flows
	tcp  *net.TCPConn
	s    dpi.Strategy
	done bool

	heard atomic.Pointer[heard]
	got   *atomic.Int64 // where the bytes are added up; nil: nowhere
}

// heard is what a connection has brought: how much, and when the last of it.
type heard struct {
	bytes int64
	at    time.Time
}

func (w *firstSend) Read(b []byte) (int, error) {
	n, err := w.Conn.Read(b)
	if n > 0 {
		if w.got != nil {
			w.got.Add(int64(n))
		}
		var was heard // one goroutine reads at a time
		if h := w.heard.Load(); h != nil {
			was = *h
		}
		w.heard.Store(&heard{was.bytes + int64(n), time.Now()})
	}
	return n, err
}

func (w *firstSend) Write(b []byte) (int, error) {
	if w.done {
		return w.Conn.Write(b)
	}
	w.done = true
	if err := w.f.send(w.tcp, w.s, b); err != nil {
		return 0, err
	}
	return len(b), nil
}
