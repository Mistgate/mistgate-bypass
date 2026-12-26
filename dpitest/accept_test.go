package dpitest

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mistgate-bypass/dpi"
)

// faulty is a listener whose first fail calls of Accept give an error, all of them when fail is negative.
type faulty struct {
	net.Listener
	fail  int64
	calls atomic.Int64
}

func (l *faulty) Accept() (net.Conn, error) {
	if n := l.calls.Add(1); l.fail < 0 || n <= l.fail {
		return nil, errors.New("the connection was lost")
	}
	return l.Listener.Accept()
}

// journal keeps what the filter logs when it stops.
type journal struct {
	testing.TB
	lines []string
}

func (j *journal) Logf(format string, a ...any) { j.lines = append(j.lines, fmt.Sprintf(format, a...)) }

func faultyListener(t *testing.T, fail int64) *faulty {
	t.Helper()
	ln, err := listen()
	if err != nil {
		t.Fatal(err)
	}
	return &faulty{Listener: ln, fail: fail}
}

// One connection that is lost before it is accepted does not take the others with it, and the reason is in the log.
func TestAcceptGoesOnAfterAnError(t *testing.T) {
	var j journal
	t.Run("filter", func(t *testing.T) {
		j.TB = t
		f := start(&j, faultyListener(t, 2), server(t), Never, Silence)
		if got, err := f.Try(dpi.Ladder()[0], hello(allowed, false)); got != Opened {
			t.Errorf("after the errors: %s, %v", got, err)
		}
	})
	if len(j.lines) != 1 || !strings.Contains(j.lines[0], "2 times: the connection was lost") {
		t.Errorf("the log: %q", j.lines)
	}
}

// A listener that always fails is asked again after a pause, and does not hold up the end of the test.
func TestAcceptPausesBetweenErrors(t *testing.T) {
	ln := faultyListener(t, -1)
	began := time.Now()
	t.Run("filter", func(t *testing.T) {
		start(t, ln, "", Never, Silence)
		time.Sleep(20 * acceptPause)
	})
	if n, most := ln.calls.Load(), int64(time.Since(began)/acceptPause)+1; n < 2 || n > most {
		t.Errorf("Accept was called %d times, want 2 to %d", n, most)
	}
}

// The end of the listener is the end of the loop, and not an error.
func TestAcceptEndsWithTheListener(t *testing.T) {
	var j journal
	t.Run("filter", func(t *testing.T) {
		j.TB = t
		ln := faultyListener(t, 0)
		f := start(&j, ln, "", Never, Silence)
		ln.Close()
		ended := make(chan struct{})
		go func() { f.wg.Wait(); close(ended) }()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Error("the loop goes on")
		}
	})
	if len(j.lines) != 0 {
		t.Errorf("the log: %q", j.lines)
	}
}
