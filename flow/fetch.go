package flow

import (
	"bufio"
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/mistgate/mistgate-bypass/dpi"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// bodyProbe is how much of the body a fetch must read to count as opened: a page that answers and then stalls (a filter
// that lets the handshake through and drops the rest) is not open.
const bodyProbe = 1024

// fetcher is what one probe connection needs; Check makes one and shares it between its goroutines.
type fetcher struct {
	f     *Flows
	dial  func(ctx context.Context, to netip.AddrPort) (*net.TCPConn, error)
	roots *x509.CertPool
	port  uint16
	try   time.Duration
	sem   chan struct{} // one token per open connection
}

// fetch makes one full attempt as a browser would: connect (to the addresses in turn, until one answers its SYN),
// send the ClientHello as s says, check the certificate, GET path, read a little of the body. opened says the page
// came; connected says a connection was made at all, which is what tells a closed address from a filtered one. The
// error is not returned: it holds addresses, and no caller needs more than these two answers.
//
// ponytail: this is mgprobe's fetch without the faces, the timings and the report. Copied, not shared: mgprobe's
// types would come with it into the API of the library. One face (chrome), one GET, no speed.
func (u *fetcher) fetch(ctx context.Context, host, path string, addrs []netip.Addr, s dpi.Strategy) (opened, connected bool) {
	select { // the wait for a token is not part of Try
	case u.sem <- struct{}{}:
		defer func() { <-u.sem }()
	case <-ctx.Done():
		return false, false
	}
	ctx, cancel := context.WithTimeout(ctx, u.try)
	defer cancel()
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
		return false, false
	}
	// Whoever ends ctx (the caller, the budget, the end of Try) closes the connection, which wakes every read and write.
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()

	uc := utls.UClient(&firstSend{Conn: conn, f: u.f, tcp: conn, s: s}, &utls.Config{ServerName: host, RootCAs: u.roots}, utls.HelloChrome_Auto)
	if uc.HandshakeContext(ctx) != nil {
		return false, true
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+path, nil)
	if err != nil {
		return false, true
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "identity")
	var resp *http.Response
	if uc.ConnectionState().NegotiatedProtocol == "h2" {
		var cc *http2.ClientConn
		if cc, err = (&http2.Transport{DisableCompression: true}).NewClientConn(uc); err == nil {
			resp, err = cc.RoundTrip(req)
		}
	} else {
		req.Close = true
		if err = req.Write(uc); err == nil {
			resp, err = http.ReadResponse(bufio.NewReader(uc), req)
		}
	}
	if err != nil {
		return false, true
	}
	defer resp.Body.Close()
	// A full read of bodyProbe bytes or the end of a shorter body: both say the server went on answering.
	_, err = io.CopyN(io.Discard, resp.Body, bodyProbe)
	return err == nil || err == io.EOF, true
}

// firstSend sends the first Write (for crypto/tls, the ClientHello) as the strategy says, through Flows.send, so that
// Config.OnSend hears of it as of any connection of the ladder. The rest goes as it is. It embeds the interface and not
// the *net.TCPConn: the latter's ReadFrom would get round Write.
type firstSend struct {
	net.Conn
	f    *Flows
	tcp  *net.TCPConn
	s    dpi.Strategy
	done bool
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
