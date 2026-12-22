package dpi

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"
)

const fakeName = "docs.example.net"

// smallest is the least size a decoy hello for name can have.
func smallest(t *testing.T, name string) int {
	t.Helper()
	for n := 1; n <= fakeLen; n++ {
		if fakeHello(name, n) != nil {
			return n
		}
	}
	t.Fatalf("no hello of %d bytes for %q", fakeLen, name)
	return 0
}

// Every size from the smallest to a browser's is exact: one record, one handshake message, the name asked for.
func TestFakeHelloSizeAndName(t *testing.T) {
	long := "a234567890123456789012345678901234567890.example.net"
	for _, name := range []string{"a.b", fakeName, long} {
		low := smallest(t, name)
		if low > 260+len(name) {
			t.Errorf("%s: the smallest is %d bytes, too large to stand in for a small ClientHello", name, low)
		}
		for n := low; n <= fakeLen; n++ {
			b := fakeHello(name, n)
			h, err := ParseClientHello(b)
			if err != nil || h.ServerName != name || len(b) != n || h.Rec0End != n {
				t.Fatalf("%s, %d bytes: got %d, name %q, record ends at %d, %v", name, n, len(b), h.ServerName, h.Rec0End, err)
			}
			if got := int(b[6])<<16 | int(b[7])<<8 | int(b[8]); got != n-9 {
				t.Fatalf("%s, %d bytes: handshake length %d", name, n, got)
			}
		}
	}
}

// The poison: a real TLS server refuses the decoy with an alert. The same bytes with the honest compression method
// get a ServerHello, so it is the poison and nothing else that is refused.
func TestFakeHelloIsRefused(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		srv := httptest.NewUnstartedServer(nil)
		srv.TLS = &tls.Config{MaxVersion: version}
		srv.StartTLS()
		defer srv.Close()
		answer := func(hello []byte) byte {
			c, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write(hello); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 1)
			if _, err := io.ReadFull(c, b); err != nil {
				t.Fatalf("no answer: %v", err)
			}
			return b[0]
		}
		fake := fakeHello(fakeName, fakeLen)
		if got := answer(fake); got != 0x15 {
			t.Errorf("max %x: the decoy got record %#x, want an alert", version, got)
		}
		honest := bytes.Replace(fake, []byte{0xcc, 0xa8, 1, 1}, []byte{0xcc, 0xa8, 1, 0}, 1)
		if bytes.Equal(honest, fake) {
			t.Fatal("the compression method is not where the test looks")
		}
		if got := answer(honest); got != 0x16 {
			t.Errorf("max %x: without the poison got record %#x, want a ServerHello", version, got)
		}
	}
}

func TestFakeSTUN(t *testing.T) {
	b := fakeBytes(stunName, 1000)
	if len(b) != stunLen || !bytes.Equal(b[4:8], []byte{0x21, 0x12, 0xa4, 0x42}) || int(b[2])<<8|int(b[3]) != stunLen-20 {
		t.Fatalf("% x", b)
	}
	if _, err := ParseClientHello(b); err == nil {
		t.Error("parses as a ClientHello")
	}
	if got := fakeBytes(stunName, 51); len(got) != 48 {
		t.Errorf("limit 51 gave %d bytes", len(got))
	}
	if fakeBytes(stunName, 23) != nil {
		t.Error("limit 23 gave a message")
	}
}

func TestFakePlan(t *testing.T) {
	s, err := NewStrategy(101, "fake", "rec:m; fake:"+fakeName+",4", 1)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Experimental || s.Supported() != CanFake {
		t.Errorf("experimental %v, supported %v", s.Experimental, s.Supported())
	}
	rec, _ := NewStrategy(2, "rec", "rec:m", 1)
	for _, pq := range []bool{false, true} {
		hello := helloFor(t, "www.youtube.com", pq)
		p := s.Plan(hello)
		if len(p) != 2 || len(p[0].Fake) != len(p[0].Data) || p[0].TTL != 4 || p[1].Fake != nil || p[1].TTL != 0 || len(p[1].Data) == 0 {
			t.Fatalf("pq=%v (%d bytes): %s", pq, len(hello), describe(p))
		}
		if len(p[0].Fake) != min(fakeLen, len(hello)+5-1) {
			t.Errorf("pq=%v: a decoy of %d bytes for a hello of %d", pq, len(p[0].Fake), len(hello))
		}
		if h, err := ParseClientHello(p[0].Fake); err != nil || h.ServerName != fakeName {
			t.Errorf("pq=%v: decoy %q %v", pq, h.ServerName, err)
		}
		// What follows the decoy is the stream "rec" would have sent.
		got, _ := join(p)
		if want, _ := join(rec.Plan(hello)); !bytes.Equal(got, want) {
			t.Errorf("pq=%v: the real bytes differ", pq)
		}
	}
	// A hello with no room for a decoy and a byte after it goes as it is, records and all.
	short := fakeHello("a.b", smallest(t, "a.b"))
	if p := s.Plan(short); len(p) != 1 || !bytes.Equal(p[0].Data, short) || p[0].Fake != nil {
		t.Errorf("%d bytes: %s", len(short), describe(p))
	}
	for _, st := range Ladder() {
		if !st.Supported() {
			t.Errorf("%s is not supported", st.Name)
		}
	}
}

// Where the primitive does not exist, it says so and nothing goes out.
func TestFakeUnsupported(t *testing.T) {
	if CanFake {
		t.Skip("this system can send a fake")
	}
	s, _ := NewStrategy(101, "fake", "fake:"+fakeName+",4", 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := Execute(c.(*net.TCPConn), s.Plan(helloFor(t, "www.youtube.com", false))); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Execute: %v", err)
	}
	c.Close()
	if b, _ := io.ReadAll(peer); len(b) != 0 {
		t.Errorf("%d bytes were sent", len(b))
	}
}
