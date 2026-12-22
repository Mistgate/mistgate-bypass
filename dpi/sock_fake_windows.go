//go:build windows

package dpi

// The decoy of a "fake" spec is sent from memory of our own that the stack keeps reading until the peer has
// acknowledged it: an overlapped WSASend with SO_SNDBUF=0 makes no copy. It goes out with a low TTL and dies on
// the way; we put the real bytes in its place, give the socket its TTL back, and the retransmission of the same
// bytes of the stream carries the real ones. Winsock says not to touch the buffer of a send in progress; this
// rests on how the stack behaves, which is why cmd/fakelab is run before a release.

import (
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CanFake says whether this system can send the decoy of a "fake" spec. It is good for a probe and not yet for every
// connection: SO_SNDBUF set back by hand turns off the system's own tuning of it, and a long upload gets slower.
const CanFake = true

// fakeWait is how long the decoy is given to leave before the real bytes take its place. The earliest the stack
// retransmits, a tail loss probe, is 10 ms; a change that comes before the decoy has left, or after a first
// retransmission of it with the TTL still low, costs the decoy or a delay, never the stream.
const fakeWait = 5 * time.Millisecond

var errFakePlan = errors.New("dpi: a plan with a fake is the head, with the fake and its TTL, then the tail")

var pendingFakes atomic.Int64

// PendingFakes is how many buffers of decoys the kernel may still read from.
func PendingFakes() int { return int(pendingFakes.Load()) }

func sendFake(c *net.TCPConn, p Plan) (err error) {
	if len(p) != 2 || len(p[0].Fake) == 0 || len(p[0].Fake) != len(p[0].Data) || p[0].TTL <= 0 || p[0].OOB ||
		p[0].Delay != 0 || len(p[1].Data) == 0 || p[1].Fake != nil || p[1].TTL != 0 || p[1].OOB || p[1].Delay != 0 {
		return errFakePlan
	}
	var noDelay int
	if err := control(c, func(h windows.Handle) (e error) {
		noDelay, e = windows.GetsockoptInt(h, windows.IPPROTO_TCP, windows.TCP_NODELAY)
		return
	}); err != nil {
		return err
	}
	// With Nagle on, the tail would wait for the head to be acknowledged, which takes a retransmission.
	if err := c.SetNoDelay(true); err != nil {
		return err
	}
	defer func() {
		if e := c.SetNoDelay(noDelay != 0); err == nil {
			err = e
		}
	}()
	wait := p[0].FakeWait
	if wait <= 0 {
		wait = fakeWait
	}
	if err := sendOver(c, p[0].Fake, p[0].Data, p[0].TTL, wait); err != nil {
		return err
	}
	// The send buffer is back, so this is copied and returns at once, behind the head that is still in flight.
	_, err = c.Write(p[1].Data)
	return err
}

// sendOver puts fake on the stream with a TTL of ttl and replaces it with real, of the same length, before the
// stack sends it again. TTL and SO_SNDBUF are what they were when it returns.
func sendOver(c *net.TCPConn, fake, real []byte, ttl int, wait time.Duration) (err error) {
	level, opt := ttlOpt(isV6(c.RemoteAddr()))
	var oldTTL, oldBuf int
	if err := control(c, func(h windows.Handle) (e error) {
		if oldTTL, e = windows.GetsockoptInt(h, level, opt); e != nil {
			return e
		}
		oldBuf, e = windows.GetsockoptInt(h, windows.SOL_SOCKET, windows.SO_SNDBUF)
		return e
	}); err != nil {
		return err
	}
	f, err := newFakeSend(fake)
	if err != nil {
		return err
	}
	// started says that the kernel has the memory. From here there is one owner of f at any time: this function
	// until it returns, then release.
	started := false
	defer func() {
		if started {
			f.release()
		} else {
			f.free()
		}
	}()
	// Deferred, so it runs on every path, and after the real bytes are in place: the TTL must not come back while
	// the decoy is still what a retransmission would carry.
	defer func() {
		if e := control(c, func(h windows.Handle) error {
			return errors.Join(windows.SetsockoptInt(h, level, opt, oldTTL),
				windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_SNDBUF, oldBuf))
		}); err == nil {
			err = e
		}
	}()
	// Control holds the socket open: a Close that comes now closes it after we are out.
	if err := control(c, func(h windows.Handle) error {
		if err := windows.SetsockoptInt(h, windows.SOL_SOCKET, windows.SO_SNDBUF, 0); err != nil {
			return err
		}
		if err := windows.SetsockoptInt(h, level, opt, ttl); err != nil {
			return err
		}
		err := windows.WSASend(h, &f.mem.buf, 1, nil, 0, &f.mem.ov, nil)
		if err != nil && err != windows.ERROR_IO_PENDING {
			return fmt.Errorf("dpi: send: %w", err) // nothing started: no completion will come
		}
		started = true
		return nil
	}); err != nil {
		return err
	}
	time.Sleep(wait)
	copy(f.data, real)
	// The TTL is still low, so an acknowledgement by now can only be for bytes that got through with it: the
	// decoy reaches the server. The send also completes when the connection breaks or is closed.
	if f.done() {
		if status := windows.NTStatus(f.mem.ov.Internal); status != 0 {
			return fmt.Errorf("dpi: send: %w", status.Errno())
		}
		return ErrFakeReached
	}
	return nil
}

// fakeMem is the start of the memory of one send; the bytes to send follow it.
type fakeMem struct {
	ov  windows.Overlapped
	buf windows.WSABuf
}

// fakeSend is one overlapped send out of memory that is not Go's: the collector neither frees nor reuses it. The
// memory, with the OVERLAPPED in it, belongs to the kernel from a WSASend that started until the event is set,
// and only then. Closing the socket does not end that by itself: closesocket starts the cancellation and may
// return first, so the event is waited for in every case.
//
// The socket is Go's and is bound to the completion port of the runtime. The low bit set in hEvent keeps this
// send off that port (documented at GetQueuedCompletionStatus): the runtime never sees an OVERLAPPED that is not
// its own, and Go's own Close and deadlines cancel only Go's operations.
type fakeSend struct {
	addr  uintptr
	mem   *fakeMem
	data  []byte
	event windows.Handle
}

func newFakeSend(fake []byte) (*fakeSend, error) {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("dpi: event: %w", err)
	}
	head := unsafe.Sizeof(fakeMem{})
	addr, err := windows.VirtualAlloc(0, head+uintptr(len(fake)), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		windows.CloseHandle(event)
		return nil, fmt.Errorf("dpi: memory: %w", err)
	}
	p := *(*unsafe.Pointer)(unsafe.Pointer(&addr)) // not Go memory; this spelling says so to vet
	f := &fakeSend{addr: addr, mem: (*fakeMem)(p), data: unsafe.Slice((*byte)(unsafe.Add(p, head)), len(fake)), event: event}
	copy(f.data, fake)
	f.mem.ov.HEvent = event | 1
	f.mem.buf = windows.WSABuf{Len: uint32(len(fake)), Buf: &f.data[0]}
	pendingFakes.Add(1)
	return f, nil
}

// done says that the kernel is through with the memory. An error of the wait counts as "no": better to keep the
// memory than to free it under the stack.
func (f *fakeSend) done() bool {
	r, err := windows.WaitForSingleObject(f.event, 0)
	return err == nil && r == windows.WAIT_OBJECT_0
}

// release gives the memory up: at once when the kernel is through with it, else from a goroutine that looks until
// it is, which is when the peer acknowledges the bytes, the connection fails or the socket is closed. It looks
// and does not wait: a wait would hold a thread of the system for every connection.
func (f *fakeSend) release() {
	if f.done() {
		f.free()
		return
	}
	go func() {
		for d := fakeWait; !f.done(); d = min(2*d, 200*time.Millisecond) {
			time.Sleep(d)
		}
		f.free()
	}()
}

// free is for memory that the kernel does not have.
func (f *fakeSend) free() {
	if errors.Join(windows.CloseHandle(f.event), windows.VirtualFree(f.addr, 0, windows.MEM_RELEASE)) == nil {
		pendingFakes.Add(-1)
	}
}
