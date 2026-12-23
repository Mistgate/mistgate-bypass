package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mistgate/mistgate-bypass/sets"
)

// The address and port a fake server says it sees the asker from. Neither may reach the report or a progress line.
const (
	seenAddr = "203.0.113.77"
	seenPort = 47391
)

type voiceFake int

const (
	fakeOpen   voiceFake = iota // answers discovery and QUIC
	fakeShape                   // drops a flow that starts with a discovery, as a filter by the first datagram would
	fakeClosed                  // answers nothing
)

func udpServer(t *testing.T, reply func(b []byte, from netip.AddrPort) []byte) int {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if r := reply(buf[:n], from); r != nil {
				c.WriteToUDPAddrPort(r, from)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// voiceServer answers like a Discord voice server: discovery with the asker's address, QUIC with something.
func voiceServer(t *testing.T, mode voiceFake) int {
	blocked := map[netip.AddrPort]bool{}
	known := map[netip.AddrPort]bool{}
	return udpServer(t, func(b []byte, from netip.AddrPort) []byte {
		disc := len(b) == 74 && binary.BigEndian.Uint32(b) == 0x00010046
		if !known[from] {
			known[from], blocked[from] = true, mode == fakeShape && disc
		}
		switch {
		case mode == fakeClosed || blocked[from]:
			return nil
		case disc:
			r := make([]byte, 74)
			binary.BigEndian.PutUint32(r, 0x00020046)
			copy(r[4:8], b[4:8])
			copy(r[8:], seenAddr)
			binary.BigEndian.PutUint16(r[72:], seenPort)
			return r
		case len(b) >= 1200 && b[0]&0xc0 == 0xc0:
			return []byte("\xc0 a QUIC answer for " + seenAddr)
		}
		return nil
	})
}

func stunFake(t *testing.T) int {
	return udpServer(t, func(b []byte, _ netip.AddrPort) []byte {
		if len(b) < 20 || b[1] != 1 {
			return nil
		}
		r := append([]byte{1, 1, 0, byte(len(seenAddr))}, b[4:20]...)
		return append(r, seenAddr...)
	})
}

func voiceProber(t *testing.T, lines *[]string, udpPorts ...int) (*prober, map[string][]netip.Addr) {
	p := testProber(1, nil)
	p.progress = func(pr Progress) { *lines = append(*lines, pr.Text) }
	p.voice.udpPorts = udpPorts
	p.voice.fallback = []voiceRegion{{"test-region", []string{"127.0.0.1"}}}
	p.voice.stun = []stunServer{{"stun.test", stunFake(t)}}
	p.voice.wait, p.voice.hold, p.voice.tick = 300*time.Millisecond, 3, time.Millisecond
	return p, map[string][]netip.Addr{"stun.test": loopback}
}

func TestVoiceUDP(t *testing.T) {
	var lines []string
	p, addrs := voiceProber(t, &lines, voiceServer(t, fakeOpen), voiceServer(t, fakeShape), voiceServer(t, fakeClosed))
	v := p.voiceUDP(context.Background(), nil, addrs)
	if v.List != "built-in" || len(v.Targets) != 3 || len(v.STUN) != 1 || v.STUN[0].Outcome != outOK {
		t.Fatalf("%+v", v)
	}
	open, shape, closed := v.Targets[0], v.Targets[1], v.Targets[2]
	if open.Verdict != "open" || len(open.Plain) != 2 || len(open.revived()) != len(udpWays) || open.QUICGoogle != outOK || open.QUICNeutral != outOK {
		t.Errorf("open: %+v", open)
	}
	// every way puts something before the discovery, so each gets through the filter by the first datagram
	if shape.Verdict != "shape" || slices.Contains(shape.Plain, outOK) || len(shape.revived()) != len(udpWays) || shape.QUICGoogle != outOK {
		t.Errorf("shape: %+v", shape)
	}
	if closed.Verdict != "closed" || len(closed.revived()) != 0 || closed.QUICGoogle != outSilence || closed.QUICNeutral != outSilence {
		t.Errorf("closed: %+v", closed)
	}
	if h := v.Hold; h == nil || h.Port != open.Port || h.Way != "" || h.Seconds != 3 || h.Answered != 3 || h.LostFrom != 0 {
		t.Errorf("hold: %+v", v.Hold)
	}

	// a held flow behind a way, when nothing answers as it is
	h := p.holdBest(context.Background(), v.Targets[1:])
	if h == nil || h.Way == "" || h.Answered != 3 {
		t.Errorf("hold behind a way: %+v", h)
	}
	if p.holdBest(context.Background(), v.Targets[2:]) != nil {
		t.Error("held a flow to a closed address")
	}

	rep := syntheticReport()
	rep.Voice = v
	text := render(rep) + strings.Join(lines, "\n")
	for _, secret := range []string{seenAddr, fmt.Sprint(seenPort)} {
		if strings.Contains(text, secret) {
			t.Errorf("the report or the progress lines contain %q", secret)
		}
	}
	for _, want := range []string{"без обхода отвечают 1 из 3", "режут по виду пакета 1", "молчит порт на отвечающем адресе: 1",
		"удержание потока 3 с (без обхода): ответы шли до конца, отвечено 3 из 3", "STUN stun.test: ok"} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
}

// A silent port is a closed address only when the address answers on no port.
func TestVoiceSummaryDeadAddress(t *testing.T) {
	rep := &Report{Voice: VoiceUDP{Targets: []VoiceTarget{
		{Addr: "104.29.1.1", Port: 19294, Verdict: "closed"}, {Addr: "104.29.1.1", Port: 19320, Verdict: "closed"},
		{Addr: "104.29.1.2", Port: 19294, Verdict: "open"}, {Addr: "104.29.1.2", Port: 19320, Verdict: "closed"},
	}}}
	text := strings.Join(voiceSummary(rep), "\n")
	for _, want := range []string{"не отвечающих ни на одном порту: 1 из 2", "молчит порт на отвечающем адресе: 1"} {
		if !strings.Contains(text, want) {
			t.Errorf("the summary lacks %q: %s", want, text)
		}
	}
}

// That UDP does not get out is said only when nothing at all has answered: a server that answers behind a way has.
func TestVoiceSummaryNoUDP(t *testing.T) {
	for verdict, want := range map[string]bool{"closed": true, "shape": false} {
		rep := &Report{Voice: VoiceUDP{STUN: []STUNResult{{Outcome: outSilence}}, Targets: []VoiceTarget{{Addr: "104.29.1.1", Port: 19294, Verdict: verdict}}}}
		if text := strings.Join(voiceSummary(rep), "\n"); strings.Contains(text, "UDP наружу не проходит") != want {
			t.Errorf("%s: %s", verdict, text)
		}
	}
}

func TestHoldResult(t *testing.T) {
	if h := holdResult(VoiceTarget{}, "", []bool{true, false, false, false, false}); h.Answered != 1 || h.LostFrom != 2 {
		t.Errorf("cut: %+v", h)
	}
	if h := holdResult(VoiceTarget{}, "", []bool{true, false, true, false, false}); h.Answered != 2 || h.LostFrom != 0 {
		t.Errorf("loss: %+v", h)
	}
}

func TestVoiceTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rtc" {
			io.WriteString(w, `[{"region":"warsaw","ips":["104.29.159.132","10.0.0.1","104.29.159.47","104.29.148.105"]},
				{"region":"bad name\n","ips":["104.29.1.1"]},{"region":"milan","ips":["104.29.133.25"]},{"region":"x","ips":["104.29.1.2"]}]`)
		}
	}))
	t.Cleanup(srv.Close)
	roots := testRoots(srv)
	p := testProber(1, roots)
	closed, _ := net.Listen("tcp4", "127.0.0.1:0")
	dead := portOf(closed.Addr())
	closed.Close()
	live := portOf(srv.Listener.Addr())
	p.voice.host, p.voice.tcpPorts = testHost, []int{live, dead}
	found := make(chan []voiceRegion, 1)
	res := p.voiceTLS(context.Background(), loopback, found)
	if len(res) != 2 || res[0].Port != live || res[0].Outcome != outOK || len(res[0].Attempts) != 2 || res[1].Outcome != outRefused {
		t.Fatalf("%+v", res)
	}
	got := <-found
	if fmt.Sprint(got) != "[{warsaw [104.29.159.132 104.29.159.47]} {milan [104.29.133.25]}]" {
		t.Errorf("regions: %v", got)
	}
	direct, ways, none, untested := voicePorts(res)
	if len(direct) != 1 || len(ways) != 0 || len(none) != 1 || len(untested) != 0 {
		t.Errorf("ports: %v %v %v", direct, ways, none)
	}
	// no address: the list is still sent, so that the UDP part does not wait for it
	p.voiceTLS(context.Background(), nil, found)
	if r := <-found; r != nil {
		t.Errorf("regions without an address: %v", r)
	}
}

func TestLadderAndTiers(t *testing.T) {
	l := probeLadder()
	for i, s := range l {
		if s.Num != i+1 {
			t.Fatalf("strategy %d is at place %d", s.Num, i+1)
		}
	}
	if len(l) != 28 || l[20].Name != "set21" || l[27].Name != "set28" {
		t.Fatalf("%d strategies", len(l))
	}
	lead := leading(l)
	for i, s := range sets.Embedded().Site("ru")[:leadingCount] {
		if len(lead) != leadingCount || lead[i].Num != s.Num {
			t.Fatalf("leading: %v", strategyNames(lead))
		}
	}
	p := testProber(1, nil)
	// with the repeats of the plain connection between the strategies
	for ti, want := range map[tier]int{tierLead: 18, tierControl: 32, tierFull: 67} {
		if got := p.planned(ti); got != want {
			t.Errorf("tier %d: %d connections, want %d", ti, got, want)
		}
	}
	for _, h := range append(fullHosts(), voiceAfter) {
		if !slices.ContainsFunc(services, func(s service) bool { return slices.Contains(s.Hosts, h) }) {
			t.Errorf("%s is not probed", h)
		}
	}
	if len(fullHosts()) != 5 {
		t.Errorf("full hosts: %v", fullHosts())
	}
}

func TestInputAndUnusable(t *testing.T) {
	got := Input{Provider: " Ростелеком\t192.168.1.7 ", City: strings.Repeat("я", 100), Link: "Мобильный"}.clean()
	if got.Provider != "Ростелеком<addr>" || len([]rune(got.City)) != 64 || got.Link != "mobile" {
		t.Errorf("%+v", got)
	}
	for in, want := range map[string]string{"д": "home", "home": "home", "м": "mobile", "": "", "?": ""} {
		if l := (Input{Link: in}).clean().Link; l != want {
			t.Errorf("%q: %q", in, l)
		}
	}
	if w := unusable(Environment{Routes: []IfType{newIfType(23), newIfType(6)}, DNSStub: []string{"x: private"}}); len(w) != 0 {
		t.Errorf("PPPoE: %v", w)
	}
	for _, e := range []Environment{{Tools: []string{"winws"}}, {WinDivert: "loaded"}, {Routes: []IfType{newIfType(53)}}} {
		rep := syntheticReport()
		rep.Unusable = unusable(e)
		text := render(rep)
		if i := strings.Index(text, "РЕЗУЛЬТАТ НЕПРИГОДЕН"); i < 0 || i > strings.Index(text, "Дата и время") {
			t.Errorf("%+v: no verdict on top", e)
		}
	}
	for in, want := range map[string]string{"192.168.0.1": "<private>", "100.64.1.2": "<100.64.0.0/10>", "169.254.1.1": "<reserved>",
		"127.0.0.1": "127.0.0.1", "198.18.0.7": "198.18.0.7", "8.8.8.8": "8.8.8.8"} {
		if got := shownAddr(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}

func TestProgress(t *testing.T) {
	var last Progress
	p := newProber(func(pr Progress) { last = pr })
	p.expect("a", 2)
	p.expect("b", 3)
	p.logf("a", "one")
	if last.Done != 1 || last.Total != 5 || last.Stage != "a" || last.Text != "one" {
		t.Errorf("%+v", last)
	}
	p.logf("a", "two")
	p.logf("a", "a line too many")
	p.finish("b")
	if last.Done != 5 || last.Total != 5 {
		t.Errorf("%+v", last)
	}
}
