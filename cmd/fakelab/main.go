// Command fakelab is the stand for the "fake" strategy of package dpi, run by hand before a release. It is
// not part of the library. The unit tests cannot show what matters, because loopback loses nothing: that the real
// bytes take the place of the decoy on a path that loses it.
//
// The far side is Linux; WSL2 on the same Windows machine will do. It is a TLS echo server that drops, with a
// socket filter, every segment that arrives with a TTL below -minttl, which to TCP is the same as a TTL that ran
// out on the way. It needs no root. The near side is Windows.
//
//	fakelab -serve 0.0.0.0:4443 -minttl 100 -open 0.0.0.0:4444        in WSL; -open loses nothing
//	fakelab -to IP:4443 -spec fake:docs.example.net,4 -n 300          every flow opens and echoes 64 KB unchanged
//	fakelab -to IP:4443 -spec fake:docs.example.net,4 -close 200      sockets closed with the decoy in flight
//	fakelab -to IP:4444 -spec fake:docs.example.net,4 -n 300 -want refused
//
// stand.ps1 does all of it from Windows, with a packet capture on the far side.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/mistgate/mistgate-bypass/dpi"
)

// blocked is the name the flows are really for; the decoy of -spec carries another.
const blocked = "www.blocked-name.test"

const echo = 64 << 10

func main() {
	serve := flag.String("serve", "", "listen here and drop segments below -minttl (Linux)")
	open := flag.String("open", "", "with -serve: listen here too and drop nothing")
	minTTL := flag.Int("minttl", 100, "the least TTL -serve lets in")
	to := flag.String("to", "", "address of the far side")
	spec := flag.String("spec", "fake:docs.example.net,4", "strategy to send with")
	n := flag.Int("n", 300, "parallel flows")
	closing := flag.Int("close", 0, "instead of flows, close this many sockets while their decoys are in flight")
	want := flag.String("want", "ok", `what every flow must come to: "ok" or "refused" (the decoy got through)`)
	flag.Parse()

	if *serve != "" {
		if *open != "" {
			go run(*open, 0)
		}
		run(*serve, *minTTL)
	}
	s, err := dpi.NewStrategy(101, "fake", *spec, dpi.DefaultSeed)
	if err != nil {
		log.Fatal(err)
	}
	if !s.Supported() {
		log.Fatal("this system cannot send a fake")
	}
	if *closing > 0 {
		closeInFlight(*to, s, *closing)
	} else {
		flows(*to, s, *n, *want)
	}
}

// run is the far side: a TLS server that sends back the first 64 KB it gets.
func run(addr string, minTTL int) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{blocked}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
	ln, err := listen(addr, minTTL)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s, TTL %d and more", addr, minTTL)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			tc := tls.Server(c, cfg)
			if err := tc.Handshake(); err != nil {
				// The addresses are left out: they say nothing here.
				var oe *net.OpError
				if errors.As(err, &oe) {
					err = oe.Err
				}
				log.Printf("%s handshake: %v", addr, err)
				return
			}
			io.CopyN(tc, tc, echo)
		}()
	}
}

func dial(to string) (*net.TCPConn, error) {
	c, err := net.DialTimeout("tcp", to, 10*time.Second)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(30 * time.Second))
	return c.(*net.TCPConn), nil
}

// one opens a connection through the strategy and checks 64 KB there and back.
func one(to string, s dpi.Strategy) (took time.Duration, outcome string) {
	c, err := dial(to)
	if err != nil {
		return 0, "dial: " + reason(err)
	}
	defer c.Close()
	tc := tls.Client(dpi.FirstWrite(c, s), &tls.Config{ServerName: blocked, InsecureSkipVerify: true})
	start := time.Now()
	if err := tc.Handshake(); err != nil {
		switch {
		case errors.Is(err, dpi.ErrFakeReached):
			return 0, "refused: fake reached"
		case strings.Contains(err.Error(), "remote error"):
			return 0, "refused: alert"
		// The server closes after its alert with the tail unread, and the reset can overtake the alert.
		case strings.Contains(err.Error(), "forcibly closed"):
			return 0, "refused: reset"
		}
		return 0, "handshake: " + reason(err)
	}
	took = time.Since(start)
	sent, got := make([]byte, echo), make([]byte, echo)
	rand.Read(sent)
	wrote := make(chan error, 1)
	go func() { _, err := tc.Write(sent); wrote <- err }()
	if _, err := io.ReadFull(tc, got); err != nil {
		return took, "echo: " + reason(err)
	}
	if err := <-wrote; err != nil {
		return took, "write: " + reason(err)
	}
	if !bytes.Equal(sent, got) {
		return took, "CORRUPT"
	}
	return took, "ok"
}

// reason is an error without the addresses, so that the same failure counts as one.
func reason(err error) string {
	var oe *net.OpError
	if errors.As(err, &oe) {
		return oe.Op + ": " + oe.Err.Error()
	}
	return err.Error()
}

func flows(to string, s dpi.Strategy, n int, want string) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	out := map[string]int{}
	var took []time.Duration
	bad := 0
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, o := one(to, s)
			mu.Lock()
			defer mu.Unlock()
			out[o]++
			if d > 0 {
				took = append(took, d)
			}
			if o != want && !strings.HasPrefix(o, want+":") {
				bad++
			}
		}()
	}
	wg.Wait()
	left := settle()
	slices.Sort(took)
	line := fmt.Sprintf("flows %q: %d, outcomes %v, buffers left %d", s.Spec(), n, out, left)
	if len(took) > 0 {
		line += fmt.Sprintf(", handshake median %v max %v", took[len(took)/2].Round(100*time.Microsecond), took[len(took)-1].Round(100*time.Microsecond))
	}
	fmt.Println(line)
	if bad > 0 || left != 0 {
		log.Fatalf("FAIL: %d flows did not come to %q, %d buffers left", bad, want, left)
	}
}

// settle waits for the kernel to give the buffers back and says how many it still has.
func settle() int {
	for end := time.Now().Add(20 * time.Second); dpi.PendingFakes() > 0 && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	return dpi.PendingFakes()
}

// closeInFlight gives every socket a TTL that the far side drops, so that neither the decoy nor any retransmission
// of its place is ever acknowledged, and closes: half of them while Execute is still at work, half after it.
func closeInFlight(to string, s dpi.Strategy, n int) {
	hello := clientHello()
	before := handles()
	var conns []*net.TCPConn
	for range n {
		c, err := dial(to)
		if err != nil {
			log.Fatal(err)
		}
		defer c.Close()
		if err := ipv4.NewConn(c).SetTTL(50); err != nil {
			log.Fatal(err)
		}
		conns = append(conns, c)
	}
	var wg sync.WaitGroup
	for i, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%2 == 1 {
				go func() { time.Sleep(time.Millisecond); c.Close() }()
			}
			dpi.Execute(c, s.Plan(hello))
		}()
	}
	wg.Wait()
	time.Sleep(500 * time.Millisecond) // past the first retransmissions, which are dropped too
	inFlight := dpi.PendingFakes()
	for _, c := range conns {
		c.Close()
	}
	left := settle()
	fmt.Printf("close %q: %d sockets, half closed during the send; %d buffers in flight before the rest were closed, %d left after; process handles %d before the dials, %d now\n",
		s.Spec(), n, inFlight, left, before, handles())
	if inFlight < n/2 || left != 0 {
		log.Fatalf("FAIL: want at least %d in flight and none left", n/2)
	}
}

// clientHello is the first write of crypto/tls for the blocked name.
func clientHello() []byte {
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		defer client.Close()
		tls.Client(client, &tls.Config{ServerName: blocked, InsecureSkipVerify: true}).Handshake()
	}()
	b := make([]byte, 5)
	if _, err := io.ReadFull(server, b); err != nil {
		log.Fatal(err)
	}
	b = append(b, make([]byte, int(b[3])<<8|int(b[4]))...)
	if _, err := io.ReadFull(server, b[5:]); err != nil {
		log.Fatal(err)
	}
	return b
}
