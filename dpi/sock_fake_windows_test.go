//go:build windows

package dpi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// What the loopback cannot show, that the real bytes replace the decoy on a path that loses it, is the job of
// cmd/fakelab. Here: every way out of the primitive gives the socket back as it was and the memory back to the system.

type sockState struct{ ttl, sndbuf, nodelay int }

func stateOf(t *testing.T, c *net.TCPConn) (s sockState) {
	t.Helper()
	err := control(c, func(h windows.Handle) (e error) {
		if s.ttl, e = windows.GetsockoptInt(h, windows.IPPROTO_IP, windows.IP_TTL); e != nil {
			return e
		}
		if s.sndbuf, e = windows.GetsockoptInt(h, windows.SOL_SOCKET, windows.SO_SNDBUF); e != nil {
			return e
		}
		s.nodelay, e = windows.GetsockoptInt(h, windows.IPPROTO_TCP, windows.TCP_NODELAY)
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// pair dials a connection over loopback and gives the socket values that are no system's defaults.
func pair(t *testing.T, ln net.Listener) (c *net.TCPConn, peer net.Conn) {
	t.Helper()
	d, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c = d.(*net.TCPConn)
	peer, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); peer.Close() })
	if err := setTTL(c, false, 77); err != nil {
		t.Fatal(err)
	}
	if err := c.SetWriteBuffer(123456); err != nil {
		t.Fatal(err)
	}
	if err := c.SetNoDelay(false); err != nil {
		t.Fatal(err)
	}
	return c, peer
}

func drained(t *testing.T) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); PendingFakes() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d buffers are still held", PendingFakes())
		}
	}
}

func fakePlan(t *testing.T) (Plan, []byte) {
	s, err := NewStrategy(101, "fake", "fake:"+fakeName+",4", 1)
	if err != nil {
		t.Fatal(err)
	}
	hello := helloFor(t, "www.youtube.com", true)
	return s.Plan(hello), hello
}

// Loopback drops nothing: the decoy arrives, the peer acknowledges it, and that is noticed.
func TestFakeReached(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for i := range 20 {
		c, peer := pair(t, ln)
		got := make(chan []byte, 1)
		p, _ := fakePlan(t)
		go func() {
			b := make([]byte, len(p[0].Fake))
			n, _ := io.ReadFull(peer, b)
			got <- b[:n]
		}()
		before := stateOf(t, c)
		if err := Execute(c, p); !errors.Is(err, ErrFakeReached) {
			t.Fatalf("round %d: %v", i, err)
		}
		if after := stateOf(t, c); after != before {
			t.Fatalf("round %d: the socket was %+v and is %+v", i, before, after)
		}
		if b := <-got; !bytes.Equal(b, p[0].Fake) {
			t.Fatalf("round %d: the peer got %d bytes, not the decoy", i, len(b))
		}
	}
	drained(t)
}

// A plan may give its decoy longer than the usual few milliseconds to leave.
func TestFakeWait(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, peer := pair(t, ln)
	go io.Copy(io.Discard, peer)
	p, _ := fakePlan(t)
	p[0].FakeWait = 80 * time.Millisecond
	start := time.Now()
	if err := Execute(c, p); !errors.Is(err, ErrFakeReached) {
		t.Fatal(err)
	}
	if took := time.Since(start); took < p[0].FakeWait {
		t.Errorf("took %v", took)
	}
}

func TestFakeSendError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p, _ := fakePlan(t)

	c, _ := pair(t, ln)
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	before := stateOf(t, c)
	if err := Execute(c, p); err == nil || errors.Is(err, ErrFakeReached) {
		t.Errorf("after CloseWrite: %v", err)
	}
	if after := stateOf(t, c); after != before {
		t.Errorf("the socket was %+v and is %+v", before, after)
	}

	c, _ = pair(t, ln)
	c.Close()
	if err := Execute(c, p); err == nil {
		t.Error("a closed socket: no error")
	}
	drained(t)
}

func TestFakeOddPlan(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, peer := pair(t, ln)
	head := Chunk{Data: []byte("real"), Fake: []byte("fake"), TTL: 4}
	tail := Chunk{Data: []byte("tail")}
	for i, p := range []Plan{
		{head},
		{tail, head},
		{head, head},
		{head, tail, tail},
		{{Data: []byte("real"), Fake: []byte("fak"), TTL: 4}, tail},
		{{Data: []byte("real"), Fake: []byte("fake")}, tail},
		{head, {Data: []byte("t"), OOB: true}},
		{head, {}},
	} {
		if err := Execute(c, p); !errors.Is(err, errFakePlan) {
			t.Errorf("plan %d: %v", i, err)
		}
	}
	c.Close()
	if b, _ := io.ReadAll(peer); len(b) != 0 {
		t.Errorf("%d bytes were sent", len(b))
	}
}

// deaf listens for a peer that takes next to nothing: its window is tiny and nobody reads, so a send larger than
// the window stays in progress until the socket is closed.
func deaf(t *testing.T) net.Listener {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var ferr error
		if err := rc.Control(func(fd uintptr) {
			ferr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF, 4096)
		}); err != nil {
			return err
		}
		return ferr
	}}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// The way out of every connection that works: the decoy is not acknowledged, Execute returns with the send still in
// progress, without waiting for it, and the socket is as it was.
func TestFakeReturnsWhileInFlight(t *testing.T) {
	c, _ := pair(t, deaf(t))
	big := bytes.Repeat([]byte("x"), 16<<10)
	before := stateOf(t, c)
	done := make(chan error, 1)
	go func() { done <- Execute(c, Plan{{Data: big, Fake: big, TTL: 64}, {Data: []byte("tail")}}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Execute waits for the acknowledgement")
	}
	if PendingFakes() != 1 {
		t.Errorf("%d sends in progress, want 1", PendingFakes())
	}
	if after := stateOf(t, c); after != before {
		t.Errorf("the socket was %+v and is %+v", before, after)
	}
	c.Close()
	drained(t)
}

// 200 sockets closed while the stack still holds their decoys: a peer with a tiny window that never reads keeps
// the sends in progress.
func TestFakeClosedInFlight(t *testing.T) {
	ln := deaf(t)
	big := bytes.Repeat([]byte("x"), 1<<18)
	p := Plan{{Data: big, Fake: big, TTL: 64}, {Data: []byte("tail")}}

	const n = 200
	for _, early := range []bool{false, true} {
		var conns []*net.TCPConn
		for range n {
			c, _ := pair(t, ln)
			conns = append(conns, c)
		}
		var wg sync.WaitGroup
		for _, c := range conns {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if early {
					go c.Close() // races with the send itself
				}
				Execute(c, p) // an error or not: what counts is that it returns and lets go
			}()
		}
		if !early {
			for end := time.Now().Add(10 * time.Second); PendingFakes() != n; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("%d sends in flight, want %d", PendingFakes(), n)
				}
			}
			time.Sleep(100 * time.Millisecond)
			if got := PendingFakes(); got != n {
				t.Fatalf("%d sends in flight before the close, want %d: memory was given up early", got, n)
			}
			for _, c := range conns {
				c.Close()
			}
		}
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("early=%v: Execute is still blocked after Close", early)
		}
		drained(t)
	}
}
